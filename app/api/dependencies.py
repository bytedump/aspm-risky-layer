from collections.abc import Callable
from datetime import UTC, datetime

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.security import decode_session_token, hash_api_token
from app.db.session import get_db
from app.models.entities import ApiToken, User, UserRepositoryAccess

SESSION_COOKIE_NAME = "aspm_session"
PENDING_2FA_COOKIE_NAME = "aspm_2fa_pending"


def get_app_settings(request: Request) -> Settings:
    settings: Settings | None = getattr(request.app.state, "settings", None)
    return settings if settings is not None else get_settings()


def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def get_optional_user(
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_app_settings),
) -> User | None:
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if not token:
        return None
    payload = decode_session_token(
        token, settings.secret_key, max_age=settings.session_max_age_seconds
    )
    if not payload or not payload.get("uid"):
        return None
    user = db.get(User, int(payload["uid"]))
    if user is None or not user.is_active:
        return None
    request.state.session_id = str(payload.get("sid") or "")
    return user


def get_current_user(user: User | None = Depends(get_optional_user)) -> User:
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )
    return user


def require_roles(*allowed_roles: str) -> Callable[..., User]:
    def _checker(user: User = Depends(get_current_user)) -> User:
        if user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{user.role}' is not permitted for this action.",
            )
        return user

    return _checker


def get_accessible_repository_ids(db: Session, user: User) -> list[int] | None:
    """Return None if user can see all repositories (admin/appsec), else explicit list of IDs."""
    if user.role in {"admin", "appsec"}:
        return None
    rows = db.scalars(
        select(UserRepositoryAccess.repository_id).where(UserRepositoryAccess.user_id == user.id)
    )
    return list(rows)


def authenticate_ingest_caller(
    request: Request,
    db: Session = Depends(get_db),
    user: User | None = Depends(get_optional_user),
) -> tuple[ApiToken | None, User | None]:
    """Allow either a scoped Bearer API token OR an authenticated Admin/AppSec session."""
    auth_header = request.headers.get("authorization", "")
    if auth_header.lower().startswith("bearer "):
        raw_token = auth_header[7:].strip()
        token_hash = hash_api_token(raw_token)
        token_obj = db.scalar(
            select(ApiToken).where(
                ApiToken.token_hash == token_hash,
                ApiToken.is_active.is_(True),
            )
        )
        if token_obj is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or inactive API token.",
            )
        now = datetime.now(UTC)
        if token_obj.expires_at is not None:
            exp = (
                token_obj.expires_at.replace(tzinfo=UTC)
                if token_obj.expires_at.tzinfo is None
                else token_obj.expires_at
            )
            if exp < now:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="API token has expired.",
                )
        token_obj.last_used_at = now
        db.commit()
        return token_obj, None

    if user is not None and user.role in {"admin", "appsec"}:
        return None, user

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Valid Bearer ingestion token or Admin/AppSec session required.",
    )
