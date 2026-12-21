import json
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.ai.providers import AIProviderError, ExternalAIBlockedError
from app.ai.triage_service import run_ai_triage
from app.api.dependencies import (
    PENDING_2FA_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    get_accessible_repository_ids,
    get_app_settings,
    get_client_ip,
    get_optional_user,
)
from app.core.config import Settings
from app.core.security import (
    SlidingWindowRateLimiter,
    build_totp_provisioning_uri,
    consume_recovery_code,
    create_csrf_token,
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
    verify_csrf_token,
    verify_password,
    verify_totp_code,
)
from app.db.session import get_db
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
    Scan,
    User,
)
from app.services.aspm_service import (
    decide_finding_exception,
    ensure_default_policy,
    record_audit,
)
from app.services.storage_service import (
    get_or_create_retention_setting,
    get_storage_health,
    purge_expired_raw_payloads,
)

TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATE_DIR))

router = APIRouter(tags=["web"])


def _csrf_for_request(request: Request, settings: Settings) -> str:
    sid = str(getattr(request.state, "session_id", "") or "")
    return create_csrf_token(sid, settings.secret_key) if sid else ""


def _check_csrf(request: Request, csrf_token: str, settings: Settings) -> None:
    sid = str(getattr(request.state, "session_id", "") or "")
    if not sid or not verify_csrf_token(csrf_token, sid, settings.secret_key):
        raise HTTPException(status_code=403, detail="Invalid or missing CSRF token.")


def _render(
    request: Request,
    template_name: str,
    context: dict[str, Any],
    *,
    user: User | None = None,
    settings: Settings | None = None,
    status_code: int = 200,
) -> HTMLResponse:
    cfg = settings or get_app_settings(request)
    full_ctx = {
        "request": request,
        "user": user,
        "csrf_token": _csrf_for_request(request, cfg) if user else "",
        "active_nav": context.get("active_nav", ""),
        "flash_error": context.get("flash_error", ""),
        "flash_success": context.get("flash_success", ""),
        **context,
    }
    return templates.TemplateResponse(request, template_name, full_ctx, status_code=status_code)


def _unauth_redirect(db: Session) -> RedirectResponse:
    users_count = db.scalar(select(func.count(User.id))) or 0
    return RedirectResponse("/setup" if users_count == 0 else "/login", status_code=303)


def _get_web_login_limiter(request: Request, settings: Settings) -> SlidingWindowRateLimiter:
    limiter: SlidingWindowRateLimiter | None = getattr(request.app.state, "login_limiter", None)
    if limiter is None:
        limiter = SlidingWindowRateLimiter(
            max_requests=settings.rate_limit_login_per_minute, window_seconds=60
        )
        request.app.state.login_limiter = limiter
    return limiter


def _get_web_finding_checked(db: Session, finding_id: int, user: User) -> Finding:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found.")
    repo_ids = get_accessible_repository_ids(db, user)
    if repo_ids is not None and finding.repository_id not in repo_ids:
        raise HTTPException(status_code=403, detail="Access denied to this repository.")
    return finding


def _issue_session_redirect(url: str, user: User, settings: Settings) -> RedirectResponse:
    sid = secrets.token_urlsafe(16)
    token = create_session_token(
        {"uid": user.id, "role": user.role, "sid": sid}, settings.secret_key
    )
    resp = RedirectResponse(url, status_code=303)
    resp.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        max_age=settings.session_max_age_seconds,
    )
    resp.delete_cookie(PENDING_2FA_COOKIE_NAME)
    return resp


@router.get("/setup", response_class=HTMLResponse)
def setup_page(request: Request, db: Session = Depends(get_db)) -> Response:
    if (db.scalar(select(func.count(User.id))) or 0) > 0:
        return RedirectResponse("/login", status_code=303)
    return _render(request, "setup.html", {})


@router.post("/setup")
def setup_submit(
    request: Request,
    username: str = Form(...),
    full_name: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    if (db.scalar(select(func.count(User.id))) or 0) > 0:
        return RedirectResponse("/login", status_code=303)
    if len(password) < 10:
        return _render(
            request, "setup.html", {"flash_error": "Password must be at least 10 characters."}
        )
    admin = User(
        username=username.strip().lower(),
        email=email.strip().lower(),
        full_name=full_name.strip(),
        password_hash=hash_password(password),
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
    return _issue_session_redirect("/", admin, settings)


@router.get("/login", response_class=HTMLResponse)
def login_page(
    request: Request,
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
) -> Response:
    if (db.scalar(select(func.count(User.id))) or 0) == 0:
        return RedirectResponse("/setup", status_code=303)
    if user is not None:
        return RedirectResponse("/", status_code=303)
    return _render(request, "login.html", {})


@router.post("/login")
def login_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    ip = get_client_ip(request)
    if not _get_web_login_limiter(request, settings).allow(f"login:{ip}"):
        return _render(
            request,
            "login.html",
            {"flash_error": "Too many login attempts. Please wait a minute."},
            status_code=429,
        )
    user = db.scalar(select(User).where(User.username == username.strip().lower()))
    if user is None or not user.is_active or not verify_password(password, user.password_hash):
        record_audit(db, action="auth.login_failed", actor_username=username, ip_address=ip)
        return _render(
            request, "login.html", {"flash_error": "Invalid username or password."}, status_code=401
        )

    if user.two_factor_method in {"totp", "email"}:
        pending_token = create_session_token(
            {"uid": user.id, "stage": "2fa", "method": user.two_factor_method},
            settings.secret_key,
        )
        if user.two_factor_method == "email":
            code = generate_email_otp()
            user.email_otp_hash = hash_api_token(code)
            user.email_otp_expires_at = datetime.now(UTC) + timedelta(minutes=10)
            db.commit()
            send_email_otp(user.email, code, settings)
        resp = RedirectResponse("/login/2fa", status_code=303)
        resp.set_cookie(
            key=PENDING_2FA_COOKIE_NAME,
            value=pending_token,
            httponly=True,
            samesite="lax",
            secure=settings.cookie_secure,
            max_age=600,
        )
        return resp

    user.last_login_at = datetime.now(UTC)
    db.commit()
    record_audit(db, action="auth.login", actor=user, ip_address=ip)
    return _issue_session_redirect("/", user, settings)


@router.get("/login/2fa", response_class=HTMLResponse)
def verify_2fa_page(
    request: Request, settings: Settings = Depends(get_app_settings)
) -> Response:
    raw = request.cookies.get(PENDING_2FA_COOKIE_NAME)
    pending = decode_session_token(raw, settings.secret_key, max_age=600) if raw else None
    if not pending:
        return RedirectResponse("/login", status_code=303)
    return _render(request, "verify_2fa.html", {"method": pending.get("method", "totp")})


@router.post("/login/2fa")
def verify_2fa_submit(
    request: Request,
    code: str = Form(...),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    ip = get_client_ip(request)
    if not _get_web_login_limiter(request, settings).allow(f"2fa:{ip}"):
        return _render(
            request,
            "verify_2fa.html",
            {"method": "totp", "flash_error": "Too many 2FA attempts. Please wait a minute."},
            status_code=429,
        )
    raw = request.cookies.get(PENDING_2FA_COOKIE_NAME)
    pending = decode_session_token(raw, settings.secret_key, max_age=600) if raw else None
    if not pending:
        return RedirectResponse("/login", status_code=303)
    user = db.get(User, int(pending["uid"]))
    if user is None or not user.is_active:
        return RedirectResponse("/login", status_code=303)

    valid = False
    if user.two_factor_method == "totp" and user.totp_secret:
        if verify_totp_code(user.totp_secret, code):
            valid = True
        elif user.recovery_codes_json:
            matched, remaining = consume_recovery_code(code, json.loads(user.recovery_codes_json))
            if matched:
                user.recovery_codes_json = json.dumps(remaining)
                valid = True
    elif user.two_factor_method == "email" and user.email_otp_hash and user.email_otp_expires_at:
        exp = (
            user.email_otp_expires_at.replace(tzinfo=UTC)
            if user.email_otp_expires_at.tzinfo is None
            else user.email_otp_expires_at
        )
        if exp > datetime.now(UTC) and hash_api_token(code.strip()) == user.email_otp_hash:
            valid = True
            user.email_otp_hash = None
            user.email_otp_expires_at = None

    if not valid:
        return _render(
            request,
            "verify_2fa.html",
            {"method": user.two_factor_method, "flash_error": "Invalid verification code."},
            status_code=401,
        )

    user.last_login_at = datetime.now(UTC)
    db.commit()
    record_audit(db, action="auth.login_2fa", actor=user, ip_address=get_client_ip(request))
    return _issue_session_redirect("/", user, settings)


@router.post("/logout")
def web_logout(
    request: Request,
    csrf_token: str = Form(...),
    user: User | None = Depends(get_optional_user),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    if user is not None:
        _check_csrf(request, csrf_token, settings)
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie(SESSION_COOKIE_NAME)
    resp.delete_cookie(PENDING_2FA_COOKIE_NAME)
    return resp


@router.get("/", response_class=HTMLResponse)
def dashboard_page(
    request: Request,
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    if user is None:
        return _unauth_redirect(db)

    repo_ids = get_accessible_repository_ids(db, user)
    open_statuses = ["new", "triaging", "confirmed"]

    def _count_sev(sev: str) -> int:
        stmt = select(func.count(Finding.id)).where(
            Finding.severity == sev, Finding.status.in_(open_statuses)
        )
        if repo_ids is not None:
            stmt = stmt.where(Finding.repository_id.in_(repo_ids or [-1]))
        return int(db.scalar(stmt) or 0)

    fixed_stmt = select(func.count(Finding.id)).where(Finding.status == "fixed")
    if repo_ids is not None:
        fixed_stmt = fixed_stmt.where(Finding.repository_id.in_(repo_ids or [-1]))

    repo_stmt = select(func.count(Repository.id))
    if repo_ids is not None:
        repo_stmt = repo_stmt.where(Repository.id.in_(repo_ids or [-1]))

    exc_stmt = select(func.count(FindingException.id)).where(FindingException.status == "pending")
    if repo_ids is not None:
        exc_stmt = exc_stmt.join(Finding, FindingException.finding_id == Finding.id).where(
            Finding.repository_id.in_(repo_ids or [-1])
        )

    findings_stmt = (
        select(Finding)
        .where(Finding.status.in_(open_statuses))
        .order_by(Finding.risk_score.desc())
        .limit(8)
    )
    events_stmt = select(GitEvent).order_by(GitEvent.occurred_at.desc()).limit(8)
    scans_stmt = select(Scan).order_by(Scan.completed_at.desc()).limit(10)
    if repo_ids is not None:
        allowed = repo_ids or [-1]
        findings_stmt = findings_stmt.where(Finding.repository_id.in_(allowed))
        events_stmt = events_stmt.where(GitEvent.repository_id.in_(allowed))
        scans_stmt = scans_stmt.where(Scan.repository_id.in_(allowed))

    return _render(
        request,
        "dashboard.html",
        {
            "active_nav": "dashboard",
            "stats": {
                "critical": _count_sev("critical"),
                "high": _count_sev("high"),
                "medium": _count_sev("medium"),
                "low": _count_sev("low"),
                "fixed": int(db.scalar(fixed_stmt) or 0),
                "repositories": int(db.scalar(repo_stmt) or 0),
                "pending_exceptions": int(db.scalar(exc_stmt) or 0),
            },
            "top_findings": list(db.scalars(findings_stmt)),
            "recent_events": list(db.scalars(events_stmt)),
            "recent_scans": list(db.scalars(scans_stmt)),
            "storage": get_storage_health(db, settings),
        },
        user=user,
        settings=settings,
    )


@router.get("/events", response_class=HTMLResponse)
def events_page(
    request: Request,
    repository_id: str = "",
    event_type: str = "",
    status: str = "",
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    if user is None:
        return _unauth_redirect(db)

    repo_ids = get_accessible_repository_ids(db, user)
    repos_stmt = select(Repository).order_by(Repository.full_name.asc())
    events_stmt = select(GitEvent).order_by(GitEvent.occurred_at.desc()).limit(100)
    if repo_ids is not None:
        allowed = repo_ids or [-1]
        repos_stmt = repos_stmt.where(Repository.id.in_(allowed))
        events_stmt = events_stmt.where(GitEvent.repository_id.in_(allowed))

    repo_id_int = int(repository_id) if repository_id.isdigit() else None
    if repo_id_int is not None:
        events_stmt = events_stmt.where(GitEvent.repository_id == repo_id_int)
    if event_type:
        events_stmt = events_stmt.where(GitEvent.event_type == event_type)
    if status:
        events_stmt = events_stmt.where(GitEvent.status == status)

    return _render(
        request,
        "events.html",
        {
            "active_nav": "events",
            "repos": list(db.scalars(repos_stmt)),
            "events": list(db.scalars(events_stmt)),
            "filters": {
                "repository_id": repo_id_int,
                "event_type": event_type,
                "status": status,
            },
        },
        user=user,
        settings=settings,
    )


@router.get("/findings", response_class=HTMLResponse)
def findings_page(
    request: Request,
    repository_id: str = "",
    severity: str = "",
    category: str = "",
    status: str = "",
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    if user is None:
        return _unauth_redirect(db)

    repo_ids = get_accessible_repository_ids(db, user)
    repos_stmt = select(Repository).order_by(Repository.full_name.asc())
    stmt = select(Finding).order_by(Finding.risk_score.desc(), Finding.last_seen_at.desc()).limit(
        150
    )
    if repo_ids is not None:
        allowed = repo_ids or [-1]
        repos_stmt = repos_stmt.where(Repository.id.in_(allowed))
        stmt = stmt.where(Finding.repository_id.in_(allowed))

    repo_id_int = int(repository_id) if repository_id.isdigit() else None
    if repo_id_int is not None:
        stmt = stmt.where(Finding.repository_id == repo_id_int)
    if severity:
        stmt = stmt.where(Finding.severity == severity)
    if category:
        stmt = stmt.where(Finding.category == category)
    if status == "open":
        stmt = stmt.where(Finding.status.in_(("new", "triaging", "confirmed")))
    elif status:
        stmt = stmt.where(Finding.status == status)

    return _render(
        request,
        "findings.html",
        {
            "active_nav": "findings",
            "repos": list(db.scalars(repos_stmt)),
            "findings": list(db.scalars(stmt)),
            "filters": {
                "repository_id": repo_id_int,
                "severity": severity,
                "category": category,
                "status": status,
            },
        },
        user=user,
        settings=settings,
    )


@router.get("/findings/{finding_id}", response_class=HTMLResponse)
def finding_detail_page(
    finding_id: int,
    request: Request,
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    if user is None:
        return _unauth_redirect(db)

    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="Finding not found.")
    repo_ids = get_accessible_repository_ids(db, user)
    if repo_ids is not None and finding.repository_id not in repo_ids:
        raise HTTPException(status_code=403, detail="Access denied.")

    try:
        raw_pretty = json.dumps(json.loads(finding.raw_finding_json), indent=2)
    except json.JSONDecodeError:
        raw_pretty = finding.raw_finding_json

    latest_ai = finding.ai_triages[0] if finding.ai_triages else None
    return _render(
        request,
        "finding_detail.html",
        {
            "active_nav": "findings",
            "finding": finding,
            "raw_pretty": raw_pretty,
            "latest_ai": latest_ai,
        },
        user=user,
        settings=settings,
    )


@router.post("/findings/{finding_id}/status")
def finding_status_submit(
    finding_id: int,
    request: Request,
    status: str = Form(...),
    comment: str = Form(""),
    csrf_token: str = Form(...),
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    if user is None:
        return _unauth_redirect(db)
    _check_csrf(request, csrf_token, settings)

    finding = _get_web_finding_checked(db, finding_id, user)
    if status in {"new", "triaging", "confirmed", "fixed", "false_positive"}:
        old = finding.status
        finding.status = status
        db.add(
            FindingEvent(
                finding_id=finding.id,
                actor_id=user.id,
                event_type="status_change",
                old_status=old,
                new_status=status,
                comment=comment.strip(),
            )
        )
        db.commit()
    return RedirectResponse(f"/findings/{finding_id}", status_code=303)


@router.post("/findings/{finding_id}/ai-triage")
def finding_ai_triage_submit(
    finding_id: int,
    request: Request,
    csrf_token: str = Form(...),
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    if user is None:
        return _unauth_redirect(db)
    _check_csrf(request, csrf_token, settings)

    finding = _get_web_finding_checked(db, finding_id, user)
    try:
        run_ai_triage(db, finding, settings, force_refresh=True)
    except (ExternalAIBlockedError, AIProviderError):
        pass
    return RedirectResponse(f"/findings/{finding_id}", status_code=303)


@router.post("/findings/{finding_id}/ai-feedback")
def finding_ai_feedback_submit(
    finding_id: int,
    request: Request,
    agreement: str = Form(...),
    csrf_token: str = Form(...),
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    if user is None:
        return _unauth_redirect(db)
    _check_csrf(request, csrf_token, settings)

    finding = _get_web_finding_checked(db, finding_id, user)
    latest = db.scalar(
        select(AITriage)
        .where(AITriage.finding_id == finding.id)
        .order_by(AITriage.created_at.desc())
    )
    if latest and agreement in {"agreed", "disagreed"}:
        latest.human_agreement = agreement
        db.commit()
    return RedirectResponse(f"/findings/{finding_id}", status_code=303)


@router.post("/findings/{finding_id}/exceptions")
def finding_exception_submit(
    finding_id: int,
    request: Request,
    justification: str = Form(...),
    expires_days: int = Form(30),
    csrf_token: str = Form(...),
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    if user is None:
        return _unauth_redirect(db)
    _check_csrf(request, csrf_token, settings)

    finding = _get_web_finding_checked(db, finding_id, user)
    exc = FindingException(
        finding_id=finding.id,
        requested_by_id=user.id,
        status="pending",
        justification=justification.strip(),
        expires_at=datetime.now(UTC) + timedelta(days=max(1, min(expires_days, 365))),
    )
    db.add(exc)
    db.commit()
    return RedirectResponse("/exceptions", status_code=303)


@router.get("/repositories", response_class=HTMLResponse)
def repositories_page(
    request: Request,
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    if user is None:
        return _unauth_redirect(db)

    repo_ids = get_accessible_repository_ids(db, user)
    stmt = select(Repository).order_by(Repository.full_name.asc())
    if repo_ids is not None:
        stmt = stmt.where(Repository.id.in_(repo_ids or [-1]))
    return _render(
        request,
        "repositories.html",
        {"active_nav": "repositories", "repos": list(db.scalars(stmt))},
        user=user,
        settings=settings,
    )


@router.post("/repositories")
def repositories_create_submit(
    request: Request,
    full_name: str = Form(...),
    criticality: str = Form("medium"),
    exposure: str = Form("internal"),
    owner_team: str = Form("platform"),
    csrf_token: str = Form(...),
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    if user is None:
        return _unauth_redirect(db)
    _check_csrf(request, csrf_token, settings)
    if user.role not in {"admin", "appsec"}:
        raise HTTPException(status_code=403, detail="Admin or AppSec role required.")

    if not db.scalar(select(Repository).where(Repository.full_name == full_name.strip())):
        repo = Repository(
            full_name=full_name.strip(),
            criticality=criticality,
            exposure=exposure,
            owner_team=owner_team.strip(),
            policy_id=ensure_default_policy(db).id,
        )
        db.add(repo)
        db.commit()
    return RedirectResponse("/repositories", status_code=303)


@router.post("/repositories/{repo_id}/tokens", response_class=HTMLResponse)
def repositories_issue_token_submit(
    repo_id: int,
    request: Request,
    name: str = Form("github-actions"),
    csrf_token: str = Form(...),
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    if user is None:
        return _unauth_redirect(db)
    _check_csrf(request, csrf_token, settings)
    if user.role not in {"admin", "appsec"}:
        raise HTTPException(status_code=403, detail="Admin or AppSec role required.")

    repo = db.get(Repository, repo_id)
    if repo is None:
        raise HTTPException(status_code=404, detail="Repository not found.")
    raw, prefix, token_hash = generate_api_token()
    db.add(
        ApiToken(
            repository_id=repo.id,
            name=name.strip(),
            token_prefix=prefix,
            token_hash=token_hash,
            created_by_id=user.id,
        )
    )
    db.commit()
    repos = list(db.scalars(select(Repository).order_by(Repository.full_name.asc())))
    return _render(
        request,
        "repositories.html",
        {"active_nav": "repositories", "repos": repos, "newly_created_token": raw},
        user=user,
        settings=settings,
    )


@router.get("/policies", response_class=HTMLResponse)
def policies_page(
    request: Request,
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    if user is None:
        return _unauth_redirect(db)
    ensure_default_policy(db)
    policies = list(db.scalars(select(Policy).order_by(Policy.id.asc())))
    return _render(
        request,
        "policies.html",
        {"active_nav": "policies", "policies": policies},
        user=user,
        settings=settings,
    )


@router.post("/policies/{policy_id}/rules")
def policy_add_rule_submit(
    policy_id: int,
    request: Request,
    priority: int = Form(25),
    name: str = Form(...),
    action: str = Form("block"),
    category: str = Form("any"),
    min_severity: str = Form("high"),
    file_pattern: str = Form(""),
    new_only: str = Form("true"),
    csrf_token: str = Form(...),
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    if user is None:
        return _unauth_redirect(db)
    _check_csrf(request, csrf_token, settings)
    if user.role not in {"admin", "appsec"}:
        raise HTTPException(status_code=403, detail="Admin or AppSec required.")

    db.add(
        PolicyRule(
            policy_id=policy_id,
            priority=priority,
            name=name.strip(),
            action=action,
            category=category,
            min_severity=min_severity,
            file_pattern=file_pattern.strip() or None,
            new_only=(new_only.lower() == "true"),
        )
    )
    db.commit()
    return RedirectResponse("/policies", status_code=303)


@router.post("/policies/rules/{rule_id}/delete")
def policy_delete_rule_submit(
    rule_id: int,
    request: Request,
    csrf_token: str = Form(...),
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    if user is None:
        return _unauth_redirect(db)
    _check_csrf(request, csrf_token, settings)
    if user.role not in {"admin", "appsec"}:
        raise HTTPException(status_code=403, detail="Admin or AppSec required.")
    rule = db.get(PolicyRule, rule_id)
    if rule:
        db.delete(rule)
        db.commit()
    return RedirectResponse("/policies", status_code=303)


@router.get("/exceptions", response_class=HTMLResponse)
def exceptions_page(
    request: Request,
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    if user is None:
        return _unauth_redirect(db)
    repo_ids = get_accessible_repository_ids(db, user)
    stmt = select(FindingException).order_by(FindingException.created_at.desc()).limit(100)
    if repo_ids is not None:
        stmt = stmt.join(Finding, FindingException.finding_id == Finding.id).where(
            Finding.repository_id.in_(repo_ids or [-1])
        )
    exceptions = list(db.scalars(stmt))
    return _render(
        request,
        "exceptions.html",
        {"active_nav": "exceptions", "exceptions": exceptions},
        user=user,
        settings=settings,
    )


@router.post("/exceptions/{exc_id}/decide")
def exception_decide_submit(
    exc_id: int,
    request: Request,
    decision: str = Form(...),
    decision_note: str = Form(""),
    csrf_token: str = Form(...),
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    if user is None:
        return _unauth_redirect(db)
    _check_csrf(request, csrf_token, settings)
    exc = db.get(FindingException, exc_id)
    if exc and decision in {"approved", "rejected"}:
        try:
            decide_finding_exception(
                db, exc=exc, approver=user, decision=decision, decision_note=decision_note
            )
        except (PermissionError, ValueError) as exc_err:
            raise HTTPException(status_code=403, detail=str(exc_err)) from exc_err
    return RedirectResponse("/exceptions", status_code=303)


@router.get("/account/security", response_class=HTMLResponse)
def account_security_page(
    request: Request,
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    if user is None:
        return _unauth_redirect(db)
    return _render(
        request, "account_security.html", {"active_nav": "security"}, user=user, settings=settings
    )


@router.post("/account/security/totp/setup", response_class=HTMLResponse)
def account_totp_setup(
    request: Request,
    csrf_token: str = Form(...),
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    if user is None:
        return _unauth_redirect(db)
    _check_csrf(request, csrf_token, settings)

    secret = generate_totp_secret()
    user.totp_secret = secret
    db.commit()
    uri = build_totp_provisioning_uri(secret, user.username)
    return _render(
        request,
        "account_security.html",
        {
            "active_nav": "security",
            "totp_secret": secret,
            "totp_qr_svg": generate_totp_qr_svg(uri),
        },
        user=user,
        settings=settings,
    )


@router.post("/account/security/totp/enable", response_class=HTMLResponse)
def account_totp_enable(
    request: Request,
    code: str = Form(...),
    csrf_token: str = Form(...),
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    if user is None:
        return _unauth_redirect(db)
    _check_csrf(request, csrf_token, settings)

    if not user.totp_secret or not verify_totp_code(user.totp_secret, code):
        return _render(
            request,
            "account_security.html",
            {"active_nav": "security", "flash_error": "Invalid 6-digit TOTP code."},
            user=user,
            settings=settings,
        )
    plain, hashed = generate_recovery_codes(8)
    user.two_factor_method = "totp"
    user.recovery_codes_json = json.dumps(hashed)
    db.commit()
    return _render(
        request,
        "account_security.html",
        {
            "active_nav": "security",
            "flash_success": "Authenticator App 2FA activated!",
            "recovery_codes": plain,
        },
        user=user,
        settings=settings,
    )


@router.post("/account/security/email/enable")
def account_email_2fa_enable(
    request: Request,
    csrf_token: str = Form(...),
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    if user is None:
        return _unauth_redirect(db)
    _check_csrf(request, csrf_token, settings)
    user.two_factor_method = "email"
    db.commit()
    return RedirectResponse("/account/security", status_code=303)


@router.post("/account/security/2fa/disable")
def account_2fa_disable(
    request: Request,
    csrf_token: str = Form(...),
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    if user is None:
        return _unauth_redirect(db)
    _check_csrf(request, csrf_token, settings)
    user.two_factor_method = "none"
    user.totp_secret = None
    user.recovery_codes_json = None
    db.commit()
    return RedirectResponse("/account/security", status_code=303)


@router.get("/admin", response_class=HTMLResponse)
def admin_page(
    request: Request,
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    if user is None:
        return _unauth_redirect(db)
    if user.role not in {"admin", "appsec"}:
        raise HTTPException(status_code=403, detail="Admin or AppSec required.")

    users = list(db.scalars(select(User).order_by(User.id.asc())))
    audits = list(db.scalars(select(AuditLog).order_by(AuditLog.created_at.desc()).limit(50)))
    return _render(
        request,
        "admin.html",
        {
            "active_nav": "admin",
            "storage": get_storage_health(db, settings),
            "ai_provider": settings.ai_provider,
            "ai_allow_external": settings.ai_allow_external,
            "users": users,
            "audit_logs": audits,
        },
        user=user,
        settings=settings,
    )


@router.post("/admin/retention")
def admin_retention_submit(
    request: Request,
    raw_payload_retention_days: int = Form(90),
    auto_purge_enabled: str = Form("false"),
    disk_alert_threshold_percent: int = Form(80),
    db_alert_threshold_mb: int = Form(4096),
    csrf_token: str = Form(...),
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    if user is None:
        return _unauth_redirect(db)
    _check_csrf(request, csrf_token, settings)
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin role required.")

    cfg = get_or_create_retention_setting(db, settings)
    cfg.raw_payload_retention_days = max(1, min(raw_payload_retention_days, 3650))
    cfg.auto_purge_enabled = auto_purge_enabled.lower() == "true"
    cfg.disk_alert_threshold_percent = max(10, min(disk_alert_threshold_percent, 99))
    cfg.db_alert_threshold_mb = max(64, db_alert_threshold_mb)
    db.commit()
    record_audit(
        db,
        action="admin.retention_update",
        actor=user,
        ip_address=get_client_ip(request),
    )
    return RedirectResponse("/admin", status_code=303)


@router.post("/admin/retention/purge")
def admin_retention_purge_submit(
    request: Request,
    csrf_token: str = Form(...),
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    if user is None:
        return _unauth_redirect(db)
    _check_csrf(request, csrf_token, settings)
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin role required.")
    purged = purge_expired_raw_payloads(db, settings=settings)
    record_audit(
        db,
        action="admin.retention_purge",
        actor=user,
        ip_address=get_client_ip(request),
        details={"purged_scans": purged},
    )
    return RedirectResponse("/admin", status_code=303)


@router.post("/admin/users")
def admin_create_user_submit(
    request: Request,
    username: str = Form(...),
    full_name: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    role: str = Form("developer"),
    csrf_token: str = Form(...),
    user: User | None = Depends(get_optional_user),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> Response:
    if user is None:
        return _unauth_redirect(db)
    _check_csrf(request, csrf_token, settings)
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin role required.")

    if role not in {"admin", "appsec", "developer"}:
        role = "developer"
    if len(password) >= 10 and not db.scalar(
        select(User).where(
            (User.username == username.strip().lower()) | (User.email == email.strip().lower())
        )
    ):
        db.add(
            User(
                username=username.strip().lower(),
                email=email.strip().lower(),
                full_name=full_name.strip(),
                password_hash=hash_password(password),
                role=role,
            )
        )
        db.commit()
        record_audit(
            db,
            action="admin.user_create",
            actor=user,
            ip_address=get_client_ip(request),
            details={"username": username.strip().lower(), "role": role},
        )
    return RedirectResponse("/admin", status_code=303)
