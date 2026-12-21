import json
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.ai.providers import AIProviderError, ExternalAIBlockedError
from app.ai.triage_service import run_ai_triage
from app.api.dependencies import (
    PENDING_2FA_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    authenticate_ingest_caller,
    get_accessible_repository_ids,
    get_app_settings,
    get_client_ip,
    get_current_user,
    require_roles,
)
from app.core.config import Settings
from app.core.security import (
    SlidingWindowRateLimiter,
    build_totp_provisioning_uri,
    consume_recovery_code,
    create_session_token,
    decode_session_token,
    generate_api_token,
    generate_email_otp,
    generate_recovery_codes,
    generate_totp_qr_svg,
    generate_totp_secret,
    hash_api_token,
    hash_password,
    send_email_otp,
    verify_github_signature,
    verify_password,
    verify_totp_code,
)
from app.db.session import get_db
from app.ingestion.parsers import ParseError
from app.models.entities import (
    AITriage,
    ApiToken,
    AuditLog,
    Finding,
    FindingEvent,
    FindingException,
    GitEvent,
    Policy,
    PolicyRule,
    Repository,
    User,
    UserRepositoryAccess,
)
from app.schemas.api import (
    AITriageFeedbackRequest,
    CreateUserRequest,
    ExceptionCreateRequest,
    ExceptionDecisionRequest,
    FindingStatusUpdateRequest,
    GitEventCreateRequest,
    LoginRequest,
    PolicyCreateRequest,
    PolicyRuleCreateRequest,
    RepositoryCreateRequest,
    RetentionUpdateRequest,
    ScanIngestRequest,
    SetupAdminRequest,
    TokenCreateRequest,
    UpdateUserRequest,
    Verify2FARequest,
)
from app.services.aspm_service import (
    decide_finding_exception,
    ensure_default_policy,
    ingest_scan_report,
    parse_github_webhook_payload,
    record_audit,
    record_git_event,
)
from app.services.storage_service import (
    get_or_create_retention_setting,
    get_storage_health,
    purge_expired_raw_payloads,
)

router = APIRouter(prefix="/api/v1", tags=["api"])


def _get_login_limiter(request: Request, settings: Settings) -> SlidingWindowRateLimiter:
    limiter: SlidingWindowRateLimiter | None = getattr(request.app.state, "login_limiter", None)
    if limiter is None:
        limiter = SlidingWindowRateLimiter(
            max_requests=settings.rate_limit_login_per_minute, window_seconds=60
        )
        request.app.state.login_limiter = limiter
    return limiter


def _get_ingest_limiter(request: Request, settings: Settings) -> SlidingWindowRateLimiter:
    limiter: SlidingWindowRateLimiter | None = getattr(request.app.state, "ingest_limiter", None)
    if limiter is None:
        limiter = SlidingWindowRateLimiter(
            max_requests=settings.rate_limit_ingest_per_minute, window_seconds=60
        )
        request.app.state.ingest_limiter = limiter
    return limiter


def _set_session_cookie(response: Response, user: User, settings: Settings) -> str:
    sid = secrets.token_urlsafe(16)
    token = create_session_token(
        {"uid": user.id, "role": user.role, "sid": sid}, settings.secret_key
    )
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        max_age=settings.session_max_age_seconds,
    )
    response.delete_cookie(PENDING_2FA_COOKIE_NAME)
    return sid


@router.get("/health")
def api_health(db: Session = Depends(get_db)) -> dict[str, Any]:
    users_count = db.scalar(select(func.count(User.id))) or 0
    return {"status": "ok", "initialized": users_count > 0}


@router.post("/setup", status_code=status.HTTP_201_CREATED)
def initial_admin_setup(
    body: SetupAdminRequest,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> dict[str, Any]:
    existing_count = db.scalar(select(func.count(User.id))) or 0
    if existing_count > 0:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Initial setup already completed. Contact your administrator.",
        )

    admin = User(
        username=body.username.strip().lower(),
        email=body.email.strip().lower(),
        full_name=body.full_name.strip(),
        password_hash=hash_password(body.password),
        role="admin",
        is_active=True,
    )
    db.add(admin)
    db.commit()
    db.refresh(admin)

    ensure_default_policy(db)
    get_or_create_retention_setting(db, settings)
    record_audit(
        db,
        action="setup.admin_created",
        actor=admin,
        target_type="user",
        target_id=str(admin.id),
        ip_address=get_client_ip(request),
    )
    return {"id": admin.id, "username": admin.username, "role": admin.role}


@router.post("/auth/login")
def login(
    body: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> dict[str, Any]:
    ip = get_client_ip(request)
    if not _get_login_limiter(request, settings).allow(f"login:{ip}"):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts. Please wait a minute.",
        )

    user = db.scalar(select(User).where(User.username == body.username.strip().lower()))
    if user is None or not user.is_active or not verify_password(body.password, user.password_hash):
        record_audit(
            db,
            action="auth.login_failed",
            actor_username=body.username,
            ip_address=ip,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )

    if user.two_factor_method in {"totp", "email"}:
        pending_token = create_session_token(
            {"uid": user.id, "stage": "2fa", "method": user.two_factor_method},
            settings.secret_key,
        )
        response.set_cookie(
            key=PENDING_2FA_COOKIE_NAME,
            value=pending_token,
            httponly=True,
            samesite="lax",
            secure=settings.cookie_secure,
            max_age=600,
        )
        delivery_note = ""
        if user.two_factor_method == "email":
            code = generate_email_otp()
            user.email_otp_hash = hash_api_token(code)
            user.email_otp_expires_at = datetime.now(UTC) + timedelta(minutes=10)
            db.commit()
            sent, note = send_email_otp(user.email, code, settings)
            delivery_note = note if sent else f"SMTP unconfigured ({note})"
        return {
            "authenticated": False,
            "requires_2fa": True,
            "method": user.two_factor_method,
            "delivery": delivery_note,
        }

    user.last_login_at = datetime.now(UTC)
    db.commit()
    _set_session_cookie(response, user, settings)
    record_audit(db, action="auth.login", actor=user, ip_address=ip)
    return {
        "authenticated": True,
        "requires_2fa": False,
        "user": {"id": user.id, "username": user.username, "role": user.role},
    }


@router.post("/auth/verify-2fa")
def verify_2fa(
    body: Verify2FARequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> dict[str, Any]:
    pending_raw = request.cookies.get(PENDING_2FA_COOKIE_NAME)
    if not pending_raw:
        raise HTTPException(status_code=401, detail="No active 2FA challenge.")
    pending = decode_session_token(pending_raw, settings.secret_key, max_age=600)
    if not pending or pending.get("stage") != "2fa":
        raise HTTPException(status_code=401, detail="2FA challenge expired or invalid.")

    user = db.get(User, int(pending["uid"]))
    if user is None or not user.is_active:
        raise HTTPException(status_code=401, detail="User unavailable.")

    valid = False
    if user.two_factor_method == "totp" and user.totp_secret:
        if verify_totp_code(user.totp_secret, body.code):
            valid = True
        elif user.recovery_codes_json:
            hashed_list = json.loads(user.recovery_codes_json)
            matched, remaining = consume_recovery_code(body.code, hashed_list)
            if matched:
                user.recovery_codes_json = json.dumps(remaining)
                valid = True
    elif user.two_factor_method == "email" and user.email_otp_hash and user.email_otp_expires_at:
        exp = (
            user.email_otp_expires_at.replace(tzinfo=UTC)
            if user.email_otp_expires_at.tzinfo is None
            else user.email_otp_expires_at
        )
        if exp > datetime.now(UTC) and hash_api_token(body.code.strip()) == user.email_otp_hash:
            valid = True
            user.email_otp_hash = None
            user.email_otp_expires_at = None

    if not valid:
        record_audit(
            db, action="auth.2fa_failed", actor=user, ip_address=get_client_ip(request)
        )
        raise HTTPException(status_code=401, detail="Invalid 2FA verification code.")

    user.last_login_at = datetime.now(UTC)
    db.commit()
    _set_session_cookie(response, user, settings)
    record_audit(db, action="auth.login_2fa", actor=user, ip_address=get_client_ip(request))
    return {
        "authenticated": True,
        "user": {"id": user.id, "username": user.username, "role": user.role},
    }


@router.post("/auth/logout")
def logout(response: Response) -> dict[str, bool]:
    response.delete_cookie(SESSION_COOKIE_NAME)
    response.delete_cookie(PENDING_2FA_COOKIE_NAME)
    return {"logged_out": True}


@router.get("/auth/me")
def me(user: User = Depends(get_current_user)) -> dict[str, Any]:
    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "full_name": user.full_name,
        "role": user.role,
        "two_factor_method": user.two_factor_method,
    }


@router.post("/auth/2fa/totp/setup")
def setup_totp(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    secret = generate_totp_secret()
    user.totp_secret = secret
    db.commit()
    uri = build_totp_provisioning_uri(secret, user.username)
    return {"secret": secret, "provisioning_uri": uri, "qr_svg": generate_totp_qr_svg(uri)}


@router.post("/auth/2fa/totp/enable")
def enable_totp(
    body: Verify2FARequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    if not user.totp_secret or not verify_totp_code(user.totp_secret, body.code):
        raise HTTPException(status_code=400, detail="Invalid TOTP code.")
    plain_codes, hashed_codes = generate_recovery_codes(8)
    user.two_factor_method = "totp"
    user.recovery_codes_json = json.dumps(hashed_codes)
    db.commit()
    record_audit(
        db, action="auth.2fa_totp_enabled", actor=user, ip_address=get_client_ip(request)
    )
    return {"enabled": True, "method": "totp", "recovery_codes": plain_codes}


@router.post("/auth/2fa/email/enable")
def enable_email_2fa(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    user.two_factor_method = "email"
    db.commit()
    record_audit(
        db, action="auth.2fa_email_enabled", actor=user, ip_address=get_client_ip(request)
    )
    return {"enabled": True, "method": "email"}


@router.post("/auth/2fa/disable")
def disable_2fa(
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    user.two_factor_method = "none"
    user.totp_secret = None
    user.recovery_codes_json = None
    db.commit()
    record_audit(db, action="auth.2fa_disabled", actor=user, ip_address=get_client_ip(request))
    return {"enabled": False, "method": "none"}


@router.get("/repositories")
def list_repositories(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    repo_ids = get_accessible_repository_ids(db, user)
    stmt = select(Repository).order_by(Repository.full_name.asc())
    if repo_ids is not None:
        stmt = stmt.where(Repository.id.in_(repo_ids or [-1]))
    repos = list(db.scalars(stmt))
    return {
        "items": [
            {
                "id": r.id,
                "full_name": r.full_name,
                "default_branch": r.default_branch,
                "url": r.url,
                "criticality": r.criticality,
                "exposure": r.exposure,
                "owner_team": r.owner_team,
                "policy_id": r.policy_id,
            }
            for r in repos
        ]
    }


@router.post("/repositories", status_code=status.HTTP_201_CREATED)
def create_repository(
    body: RepositoryCreateRequest,
    request: Request,
    user: User = Depends(require_roles("admin", "appsec")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    existing = db.scalar(select(Repository).where(Repository.full_name == body.full_name))
    if existing:
        raise HTTPException(status_code=409, detail="Repository already registered.")
    policy_id = body.policy_id or ensure_default_policy(db).id
    repo = Repository(
        full_name=body.full_name.strip(),
        default_branch=body.default_branch.strip(),
        url=body.url.strip(),
        criticality=body.criticality,
        exposure=body.exposure,
        owner_team=body.owner_team.strip(),
        policy_id=policy_id,
    )
    db.add(repo)
    db.commit()
    db.refresh(repo)
    record_audit(
        db,
        action="repository.create",
        actor=user,
        target_type="repository",
        target_id=str(repo.id),
        ip_address=get_client_ip(request),
        details={"full_name": repo.full_name},
    )
    return {"id": repo.id, "full_name": repo.full_name, "policy_id": repo.policy_id}


@router.post("/repositories/{repo_id}/tokens", status_code=status.HTTP_201_CREATED)
def create_repository_token(
    repo_id: int,
    body: TokenCreateRequest,
    request: Request,
    user: User = Depends(require_roles("admin", "appsec")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    repo = db.get(Repository, repo_id)
    if repo is None:
        raise HTTPException(status_code=404, detail="Repository not found.")
    raw, prefix, token_hash = generate_api_token()
    expires_at = (
        datetime.now(UTC) + timedelta(days=body.expires_days) if body.expires_days else None
    )
    tok = ApiToken(
        repository_id=repo.id,
        name=body.name.strip(),
        token_prefix=prefix,
        token_hash=token_hash,
        scopes=body.scopes,
        created_by_id=user.id,
        expires_at=expires_at,
    )
    db.add(tok)
    db.commit()
    db.refresh(tok)
    record_audit(
        db,
        action="token.create",
        actor=user,
        target_type="api_token",
        target_id=str(tok.id),
        ip_address=get_client_ip(request),
        details={"repository": repo.full_name, "prefix": prefix},
    )
    return {
        "id": tok.id,
        "name": tok.name,
        "prefix": prefix,
        "token": raw,  # Shown ONCE only
        "expires_at": expires_at.isoformat() if expires_at else None,
    }


def _resolve_repo_for_ingest(
    db: Session, repo_full_name: str, api_token: ApiToken | None
) -> Repository:
    repo = db.scalar(select(Repository).where(Repository.full_name == repo_full_name))
    if repo is None:
        raise HTTPException(
            status_code=404,
            detail=f"Repository '{repo_full_name}' is not registered in ASPM Risky Layer.",
        )
    if api_token is not None and api_token.repository_id is not None:
        if api_token.repository_id != repo.id:
            raise HTTPException(
                status_code=403,
                detail="API token is scoped to a different repository.",
            )
    return repo


@router.post("/ingest/scan", status_code=status.HTTP_201_CREATED)
def ingest_scan(
    body: ScanIngestRequest,
    request: Request,
    caller: tuple[ApiToken | None, User | None] = Depends(authenticate_ingest_caller),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> dict[str, Any]:
    ip = get_client_ip(request)
    if not _get_ingest_limiter(request, settings).allow(f"ingest:{ip}"):
        raise HTTPException(status_code=429, detail="Ingestion rate limit exceeded.")

    api_token, _ = caller
    repo = _resolve_repo_for_ingest(db, body.repository.strip(), api_token)
    try:
        scan, decision, comment_md, resolved_count = ingest_scan_report(
            db,
            repo=repo,
            raw_payload=body.raw_payload,
            commit_sha=body.commit_sha,
            branch=body.branch,
            pr_number=body.pr_number,
            actor=body.actor,
            workflow_run_id=body.workflow_run_id,
            format_hint=body.format_hint,
            tool_hint=body.tool_hint,
            run_ai_triage_now=body.run_ai_triage,
            settings=settings,
        )
    except ParseError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=413, detail=str(exc)) from exc

    return {
        "scan_id": scan.id,
        "repository": repo.full_name,
        "tool_name": scan.tool_name,
        "category": scan.category,
        "gate_status": scan.gate_status,
        "findings_total": scan.findings_total,
        "findings_new": scan.findings_new,
        "findings_resolved": resolved_count,
        "gate_summary": decision.to_summary_dict(),
        "pr_comment_markdown": comment_md,
    }


@router.post("/ingest/git-event", status_code=status.HTTP_201_CREATED)
def ingest_git_event(
    body: GitEventCreateRequest,
    caller: tuple[ApiToken | None, User | None] = Depends(authenticate_ingest_caller),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    api_token, _ = caller
    repo = _resolve_repo_for_ingest(db, body.repository.strip(), api_token)
    ev = record_git_event(db, repo, body.model_dump())
    return {"id": ev.id, "repository": repo.full_name, "event_type": ev.event_type}


@router.post("/webhooks/github", status_code=status.HTTP_201_CREATED)
async def github_webhook(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> dict[str, Any]:
    raw_body = await request.body()
    sig = request.headers.get("x-hub-signature-256", "")
    if settings.github_webhook_secret:
        if not verify_github_signature(raw_body, sig, settings.github_webhook_secret):
            raise HTTPException(status_code=401, detail="Invalid GitHub webhook signature.")
    else:
        # Require Bearer token if no global webhook HMAC secret is configured
        auth_header = request.headers.get("authorization", "")
        if not auth_header.lower().startswith("bearer "):
            raise HTTPException(
                status_code=401,
                detail="Configure GITHUB_WEBHOOK_SECRET or supply a Bearer API token.",
            )
        token_hash = hash_api_token(auth_header[7:].strip())
        if not db.scalar(
            select(ApiToken).where(ApiToken.token_hash == token_hash, ApiToken.is_active.is_(True))
        ):
            raise HTTPException(status_code=401, detail="Invalid Bearer token.")

    event_header = request.headers.get("x-github-event", "")
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON webhook body.") from exc

    normalized = parse_github_webhook_payload(event_header, payload)
    if normalized is None:
        return {"ignored": True, "event": event_header}

    repo = db.scalar(select(Repository).where(Repository.full_name == normalized["repository"]))
    if repo is None:
        raise HTTPException(status_code=404, detail="Repository not registered.")
    ev = record_git_event(db, repo, normalized)
    return {"id": ev.id, "event_type": ev.event_type, "status": ev.status}


@router.get("/git-events")
def list_git_events(
    repository_id: int | None = None,
    event_type: str | None = None,
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    repo_ids = get_accessible_repository_ids(db, user)
    stmt = select(GitEvent).order_by(GitEvent.occurred_at.desc()).limit(limit)
    if repo_ids is not None:
        stmt = stmt.where(GitEvent.repository_id.in_(repo_ids or [-1]))
    if repository_id is not None:
        stmt = stmt.where(GitEvent.repository_id == repository_id)
    if event_type:
        stmt = stmt.where(GitEvent.event_type == event_type)
    if status_filter:
        stmt = stmt.where(GitEvent.status == status_filter)
    events = list(db.scalars(stmt))
    return {
        "items": [
            {
                "id": e.id,
                "repository_id": e.repository_id,
                "event_type": e.event_type,
                "action": e.action,
                "actor": e.actor,
                "branch": e.branch,
                "base_branch": e.base_branch,
                "commit_sha": e.commit_sha,
                "pr_number": e.pr_number,
                "issue_number": e.issue_number,
                "tag_name": e.tag_name,
                "fork_source": e.fork_source,
                "title": e.title,
                "status": e.status,
                "workflow_name": e.workflow_name,
                "error_summary": e.error_summary,
                "occurred_at": e.occurred_at.isoformat(),
            }
            for e in events
        ]
    }


@router.get("/findings")
def list_findings(
    repository_id: int | None = None,
    severity: str | None = None,
    category: str | None = None,
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=100, ge=1, le=500),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    repo_ids = get_accessible_repository_ids(db, user)
    stmt = select(Finding).order_by(Finding.risk_score.desc(), Finding.last_seen_at.desc()).limit(
        limit
    )
    if repo_ids is not None:
        stmt = stmt.where(Finding.repository_id.in_(repo_ids or [-1]))
    if repository_id is not None:
        stmt = stmt.where(Finding.repository_id == repository_id)
    if severity:
        stmt = stmt.where(Finding.severity == severity)
    if category:
        stmt = stmt.where(Finding.category == category)
    if status_filter:
        stmt = stmt.where(Finding.status == status_filter)

    items = list(db.scalars(stmt))
    return {
        "items": [
            {
                "id": f.id,
                "repository_id": f.repository_id,
                "title": f.title,
                "tool_name": f.tool_name,
                "category": f.category,
                "severity": f.severity,
                "risk_score": f.risk_score,
                "status": f.status,
                "file_path": f.file_path,
                "line_start": f.line_start,
                "cve_id": f.cve_id,
                "cwe_id": f.cwe_id,
                "package_name": f.package_name,
                "package_status": f.package_status,
                "occurrence_count": f.occurrence_count,
                "has_ai_triage": len(f.ai_triages) > 0,
                "ai_verdict": f.ai_triages[0].verdict if f.ai_triages else None,
            }
            for f in items
        ]
    }


def _get_finding_checked(db: Session, finding_id: int, user: User) -> Finding:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found.")
    repo_ids = get_accessible_repository_ids(db, user)
    if repo_ids is not None and finding.repository_id not in repo_ids:
        raise HTTPException(status_code=403, detail="Access denied to this repository.")
    return finding


@router.get("/findings/{finding_id}")
def get_finding_detail(
    finding_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    f = _get_finding_checked(db, finding_id, user)
    try:
        raw_obj = json.loads(f.raw_finding_json)
    except json.JSONDecodeError:
        raw_obj = {"raw": f.raw_finding_json}

    return {
        "id": f.id,
        "repository_id": f.repository_id,
        "fingerprint": f.fingerprint,
        "title": f.title,
        "description": f.description,
        "tool_name": f.tool_name,
        "category": f.category,
        "rule_id": f.rule_id,
        "severity": f.severity,
        "risk_score": f.risk_score,
        "status": f.status,
        "file_path": f.file_path,
        "line_start": f.line_start,
        "line_end": f.line_end,
        "code_snippet": f.code_snippet,
        "cve_id": f.cve_id,
        "cwe_id": f.cwe_id,
        "cvss_score": f.cvss_score,
        "epss_score": f.epss_score,
        "is_kev": f.is_kev,
        "reachability": f.reachability,
        "package_name": f.package_name,
        "package_version": f.package_version,
        "fixed_version": f.fixed_version,
        "package_status": f.package_status,
        "occurrence_count": f.occurrence_count,
        "raw_finding": raw_obj,
        "ai_triages": [
            {
                "id": t.id,
                "provider": t.provider,
                "model_name": t.model_name,
                "verdict": t.verdict,
                "confidence": t.confidence,
                "reasoning": t.reasoning,
                "suggested_fix": t.suggested_fix,
                "duplicate_group_hint": t.duplicate_group_hint,
                "human_agreement": t.human_agreement,
                "created_at": t.created_at.isoformat(),
            }
            for t in f.ai_triages
        ],
        "exceptions": [
            {
                "id": e.id,
                "status": e.status,
                "justification": e.justification,
                "decision_note": e.decision_note,
                "expires_at": e.expires_at.isoformat(),
            }
            for e in f.exceptions
        ],
    }


@router.patch("/findings/{finding_id}/status")
def update_finding_status(
    finding_id: int,
    body: FindingStatusUpdateRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    f = _get_finding_checked(db, finding_id, user)
    if body.status == "risk_accepted" and user.role not in {"admin", "appsec"}:
        raise HTTPException(
            status_code=403,
            detail="Developers must submit a risk-acceptance exception for AppSec approval.",
        )
    old_status = f.status
    f.status = body.status
    db.add(
        FindingEvent(
            finding_id=f.id,
            actor_id=user.id,
            event_type="status_change",
            old_status=old_status,
            new_status=body.status,
            comment=body.comment,
        )
    )
    db.commit()
    record_audit(
        db,
        action="finding.status_update",
        actor=user,
        target_type="finding",
        target_id=str(f.id),
        ip_address=get_client_ip(request),
        details={"old": old_status, "new": body.status},
    )
    return {"id": f.id, "status": f.status}


@router.post("/findings/{finding_id}/ai-triage")
def trigger_ai_triage(
    finding_id: int,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> dict[str, Any]:
    f = _get_finding_checked(db, finding_id, user)
    try:
        triage = run_ai_triage(db, f, settings, force_refresh=True)
    except (ExternalAIBlockedError, AIProviderError) as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    if triage is None:
        raise HTTPException(status_code=400, detail="AI provider is disabled (AI_PROVIDER=none).")
    return {
        "id": triage.id,
        "provider": triage.provider,
        "verdict": triage.verdict,
        "confidence": triage.confidence,
        "reasoning": triage.reasoning,
        "suggested_fix": triage.suggested_fix,
    }


@router.post("/findings/{finding_id}/ai-feedback")
def submit_ai_feedback(
    finding_id: int,
    body: AITriageFeedbackRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    f = _get_finding_checked(db, finding_id, user)
    latest = db.scalar(
        select(AITriage)
        .where(AITriage.finding_id == f.id)
        .order_by(AITriage.created_at.desc())
    )
    if latest is None:
        raise HTTPException(status_code=404, detail="No AI triage record for this finding.")
    latest.human_agreement = body.agreement
    db.commit()
    return {"triage_id": latest.id, "human_agreement": latest.human_agreement}


@router.post("/findings/{finding_id}/exceptions", status_code=status.HTTP_201_CREATED)
def request_exception(
    finding_id: int,
    body: ExceptionCreateRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    f = _get_finding_checked(db, finding_id, user)
    exc = FindingException(
        finding_id=f.id,
        requested_by_id=user.id,
        status="pending",
        justification=body.justification.strip(),
        expires_at=body.expires_at,
    )
    db.add(exc)
    db.add(
        FindingEvent(
            finding_id=f.id,
            actor_id=user.id,
            event_type="exception_requested",
            old_status=f.status,
            new_status=f.status,
            comment=body.justification.strip(),
        )
    )
    db.commit()
    db.refresh(exc)
    record_audit(
        db,
        action="exception.request",
        actor=user,
        target_type="finding_exception",
        target_id=str(exc.id),
        ip_address=get_client_ip(request),
    )
    return {"id": exc.id, "status": exc.status, "finding_id": f.id}


@router.post("/exceptions/{exception_id}/decide")
def decide_exception_endpoint(
    exception_id: int,
    body: ExceptionDecisionRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    exc = db.get(FindingException, exception_id)
    if exc is None:
        raise HTTPException(status_code=404, detail="Exception not found.")
    try:
        decided = decide_finding_exception(
            db,
            exc=exc,
            approver=user,
            decision=body.decision,
            decision_note=body.decision_note,
        )
    except PermissionError as err:
        raise HTTPException(status_code=403, detail=str(err)) from err
    except ValueError as err:
        raise HTTPException(status_code=400, detail=str(err)) from err

    record_audit(
        db,
        action=f"exception.{decided.status}",
        actor=user,
        target_type="finding_exception",
        target_id=str(decided.id),
        ip_address=get_client_ip(request),
    )
    return {"id": decided.id, "status": decided.status, "approved_by_id": decided.approved_by_id}


@router.get("/policies")
def list_policies(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    ensure_default_policy(db)
    policies = list(db.scalars(select(Policy).order_by(Policy.id.asc())))
    return {
        "items": [
            {
                "id": p.id,
                "name": p.name,
                "description": p.description,
                "is_default": p.is_default,
                "baseline_mode": p.baseline_mode,
                "rules": [
                    {
                        "id": r.id,
                        "priority": r.priority,
                        "name": r.name,
                        "enabled": r.enabled,
                        "action": r.action,
                        "category": r.category,
                        "min_severity": r.min_severity,
                        "require_kev": r.require_kev,
                        "min_epss": r.min_epss,
                        "new_only": r.new_only,
                        "file_pattern": r.file_pattern,
                    }
                    for r in p.rules
                ],
            }
            for p in policies
        ]
    }


@router.post("/policies", status_code=status.HTTP_201_CREATED)
def create_policy(
    body: PolicyCreateRequest,
    user: User = Depends(require_roles("admin", "appsec")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    policy = Policy(
        name=body.name.strip(),
        description=body.description.strip(),
        is_default=body.is_default,
        baseline_mode=body.baseline_mode,
    )
    db.add(policy)
    db.commit()
    db.refresh(policy)
    return {"id": policy.id, "name": policy.name}


@router.post("/policies/{policy_id}/rules", status_code=status.HTTP_201_CREATED)
def add_policy_rule(
    policy_id: int,
    body: PolicyRuleCreateRequest,
    request: Request,
    user: User = Depends(require_roles("admin", "appsec")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    policy = db.get(Policy, policy_id)
    if policy is None:
        raise HTTPException(status_code=404, detail="Policy not found.")
    rule = PolicyRule(policy_id=policy.id, **body.model_dump())
    db.add(rule)
    db.commit()
    db.refresh(rule)
    record_audit(
        db,
        action="policy.rule_create",
        actor=user,
        target_type="policy_rule",
        target_id=str(rule.id),
        ip_address=get_client_ip(request),
        details={"policy": policy.name, "rule": rule.name, "action": rule.action},
    )
    return {"id": rule.id, "name": rule.name, "action": rule.action, "priority": rule.priority}


@router.delete("/policies/rules/{rule_id}")
def delete_policy_rule(
    rule_id: int,
    request: Request,
    user: User = Depends(require_roles("admin", "appsec")),
    db: Session = Depends(get_db),
) -> dict[str, bool]:
    rule = db.get(PolicyRule, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Rule not found.")
    db.delete(rule)
    db.commit()
    record_audit(
        db,
        action="policy.rule_delete",
        actor=user,
        target_type="policy_rule",
        target_id=str(rule_id),
        ip_address=get_client_ip(request),
    )
    return {"deleted": True}


@router.get("/admin/users")
def list_users(
    user: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    users = list(db.scalars(select(User).order_by(User.id.asc())))
    return {
        "items": [
            {
                "id": u.id,
                "username": u.username,
                "email": u.email,
                "full_name": u.full_name,
                "role": u.role,
                "is_active": u.is_active,
                "two_factor_method": u.two_factor_method,
                "repository_ids": [acc.repository_id for acc in u.repository_accesses],
            }
            for u in users
        ]
    }


@router.post("/admin/users", status_code=status.HTTP_201_CREATED)
def create_user(
    body: CreateUserRequest,
    request: Request,
    admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    exists = db.scalar(
        select(User).where(
            (User.username == body.username.lower()) | (User.email == body.email.lower())
        )
    )
    if exists:
        raise HTTPException(status_code=409, detail="Username or email already exists.")
    new_user = User(
        username=body.username.strip().lower(),
        email=body.email.strip().lower(),
        full_name=body.full_name.strip(),
        password_hash=hash_password(body.password),
        role=body.role,
        must_change_password=body.must_change_password,
    )
    db.add(new_user)
    db.flush()
    for repo_id in set(body.repository_ids):
        db.add(UserRepositoryAccess(user_id=new_user.id, repository_id=repo_id))
    db.commit()
    db.refresh(new_user)
    record_audit(
        db,
        action="admin.user_create",
        actor=admin,
        target_type="user",
        target_id=str(new_user.id),
        ip_address=get_client_ip(request),
        details={"username": new_user.username, "role": new_user.role},
    )
    return {"id": new_user.id, "username": new_user.username, "role": new_user.role}


@router.patch("/admin/users/{user_id}")
def update_user(
    user_id: int,
    body: UpdateUserRequest,
    request: Request,
    admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="User not found.")
    if body.role is not None:
        target.role = body.role
    if body.is_active is not None:
        if target.id == admin.id and not body.is_active:
            raise HTTPException(status_code=400, detail="Admin cannot deactivate themselves.")
        target.is_active = body.is_active
    if body.repository_ids is not None:
        target.repository_accesses.clear()
        db.flush()
        for repo_id in set(body.repository_ids):
            db.add(UserRepositoryAccess(user_id=target.id, repository_id=repo_id))
    db.commit()
    record_audit(
        db,
        action="admin.user_update",
        actor=admin,
        target_type="user",
        target_id=str(target.id),
        ip_address=get_client_ip(request),
    )
    return {"id": target.id, "role": target.role, "is_active": target.is_active}


@router.get("/admin/storage")
def admin_storage_health(
    admin: User = Depends(require_roles("admin", "appsec")),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> dict[str, Any]:
    return get_storage_health(db, settings)


@router.put("/admin/retention")
def update_retention(
    body: RetentionUpdateRequest,
    request: Request,
    admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> dict[str, Any]:
    cfg = get_or_create_retention_setting(db, settings)
    cfg.raw_payload_retention_days = body.raw_payload_retention_days
    cfg.auto_purge_enabled = body.auto_purge_enabled
    cfg.disk_alert_threshold_percent = body.disk_alert_threshold_percent
    cfg.db_alert_threshold_mb = body.db_alert_threshold_mb
    db.commit()
    record_audit(
        db,
        action="admin.retention_update",
        actor=admin,
        ip_address=get_client_ip(request),
        details=body.model_dump(),
    )
    return get_storage_health(db, settings)


@router.post("/admin/retention/purge")
def trigger_retention_purge(
    request: Request,
    admin: User = Depends(require_roles("admin")),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> dict[str, Any]:
    purged_count = purge_expired_raw_payloads(db, settings=settings)
    record_audit(
        db,
        action="admin.retention_purge",
        actor=admin,
        ip_address=get_client_ip(request),
        details={"purged_scans": purged_count},
    )
    return {"purged_scans": purged_count}


@router.get("/admin/audit-logs")
def list_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    admin: User = Depends(require_roles("admin", "appsec")),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    rows = list(db.scalars(select(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit)))
    return {
        "items": [
            {
                "id": a.id,
                "actor": a.actor_username,
                "action": a.action,
                "target_type": a.target_type,
                "target_id": a.target_id,
                "ip_address": a.ip_address,
                "details": a.details_json,
                "created_at": a.created_at.isoformat(),
            }
            for a in rows
        ]
    }
