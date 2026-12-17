import hashlib
import hmac
import io
import secrets
import smtplib
import threading
import time
from collections import deque
from email.message import EmailMessage
from typing import Any

import pyotp
import segno
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

from app.core.config import Settings

_password_hasher = PasswordHasher()


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _password_hasher.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against an Argon2 hash."""
    try:
        return bool(_password_hasher.verify(password_hash, plain_password))
    except (VerificationError, InvalidHashError):
        return False


def hash_api_token(raw_token: str) -> str:
    """Compute SHA-256 hex digest of an ingestion token or OTP code."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_api_token() -> tuple[str, str, str]:
    """Generate (plaintext_token, display_prefix, sha256_hash)."""
    raw = f"rl_{secrets.token_urlsafe(36)}"
    prefix = raw[:10]
    return raw, prefix, hash_api_token(raw)


def create_session_token(payload: dict[str, Any], secret_key: str) -> str:
    serializer = URLSafeTimedSerializer(secret_key, salt="aspm-session-v1")
    return str(serializer.dumps(payload))


def decode_session_token(token: str, secret_key: str, max_age: int) -> dict[str, Any] | None:
    serializer = URLSafeTimedSerializer(secret_key, salt="aspm-session-v1")
    try:
        data = serializer.loads(token, max_age=max_age)
        return data if isinstance(data, dict) else None
    except (BadSignature, SignatureExpired):
        return None


def create_csrf_token(session_id: str, secret_key: str) -> str:
    serializer = URLSafeTimedSerializer(secret_key, salt="aspm-csrf-v1")
    return str(serializer.dumps({"sid": session_id}))


def verify_csrf_token(token: str, session_id: str, secret_key: str, max_age: int = 28800) -> bool:
    serializer = URLSafeTimedSerializer(secret_key, salt="aspm-csrf-v1")
    try:
        data = serializer.loads(token, max_age=max_age)
        if not isinstance(data, dict):
            return False
        return hmac.compare_digest(str(data.get("sid") or ""), session_id)
    except (BadSignature, SignatureExpired):
        return False


def generate_totp_secret() -> str:
    return pyotp.random_base32()


def build_totp_provisioning_uri(
    secret: str, username: str, issuer: str = "ASPM Risky Layer"
) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=issuer)


def generate_totp_qr_svg(provisioning_uri: str) -> str:
    """Render an offline inline SVG QR code for TOTP enrollment (zero external CDN calls)."""
    qr = segno.make(provisioning_uri, error="m")
    buf = io.BytesIO()
    qr.save(buf, kind="svg", scale=5, xmldecl=False, dark="#0f172a", light="#ffffff")
    return buf.getvalue().decode("utf-8")


def verify_totp_code(secret: str, code: str) -> bool:
    cleaned = "".join(ch for ch in code if ch.isdigit())
    if len(cleaned) != 6:
        return False
    return bool(pyotp.TOTP(secret).verify(cleaned, valid_window=1))


def generate_recovery_codes(count: int = 8) -> tuple[list[str], list[str]]:
    """Return (plaintext_recovery_codes, sha256_hashed_codes)."""
    plain: list[str] = []
    hashed: list[str] = []
    for _ in range(count):
        code = f"{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}"
        plain.append(code)
        hashed.append(hash_api_token(code))
    return plain, hashed


def consume_recovery_code(code: str, hashed_codes: list[str]) -> tuple[bool, list[str]]:
    """Consume a one-time recovery code if valid, returning (matched, remaining_hashes)."""
    candidate_hash = hash_api_token(code.strip().upper())
    for idx, stored in enumerate(hashed_codes):
        if hmac.compare_digest(stored, candidate_hash):
            remaining = hashed_codes[:idx] + hashed_codes[idx + 1 :]
            return True, remaining
    return False, hashed_codes


def generate_email_otp() -> str:
    """Generate a cryptographically secure 6-digit OTP code."""
    return f"{secrets.randbelow(1_000_000):06d}"


def send_email_otp(recipient: str, code: str, settings: Settings) -> tuple[bool, str]:
    """Send a 6-digit 2FA OTP via configured SMTP server."""
    if not settings.smtp_host:
        return False, "SMTP is not configured on this server."
    msg = EmailMessage()
    msg["Subject"] = f"[{settings.app_name}] Your 2FA verification code"
    msg["From"] = settings.smtp_from_email
    msg["To"] = recipient
    msg.set_content(
        f"Your 6-digit verification code is: {code}\n\n"
        "This code expires in 10 minutes. If you did not attempt to sign in, "
        "contact your security administrator immediately."
    )
    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as server:
            if settings.smtp_use_tls:
                server.starttls()
            if settings.smtp_username:
                server.login(settings.smtp_username, settings.smtp_password)
            server.send_message(msg)
        return True, "sent"
    except Exception as exc:  # noqa: BLE001
        return False, f"SMTP error: {exc}"


def verify_github_signature(payload: bytes, signature_header: str, secret: str) -> bool:
    """Verify GitHub X-Hub-Signature-256 HMAC header in constant time."""
    if not secret or not signature_header or not signature_header.startswith("sha256="):
        return False
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header)


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter for login and ingestion endpoints."""

    def __init__(self, max_requests: int, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._hits.setdefault(key, deque())
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                return False
            bucket.append(now)
            return True

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()
