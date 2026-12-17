from datetime import UTC, datetime, timedelta

import pyotp
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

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
    verify_csrf_token,
    verify_github_signature,
    verify_password,
    verify_totp_code,
)
from app.db.session import Base
from app.models.entities import Repository, RetentionSetting, Scan
from app.services.storage_service import get_storage_health, purge_expired_raw_payloads


@pytest.mark.unit
def test_argon2_password_hashing_and_verification():
    hashed = hash_password("Str0ng!IntranetPass2026")
    assert hashed.startswith("$argon2")
    assert verify_password("Str0ng!IntranetPass2026", hashed) is True
    assert verify_password("WrongPassword", hashed) is False


@pytest.mark.unit
def test_api_token_generation_stores_only_hash():
    raw, prefix, token_hash = generate_api_token()
    assert raw.startswith("rl_")
    assert raw.startswith(prefix)
    assert token_hash == hash_api_token(raw)
    assert raw not in token_hash


@pytest.mark.unit
def test_totp_2fa_qr_svg_and_recovery_codes():
    secret = generate_totp_secret()
    uri = build_totp_provisioning_uri(secret, "admin")
    assert "otpauth://totp/" in uri
    svg = generate_totp_qr_svg(uri)
    assert "<svg" in svg

    current_code = pyotp.TOTP(secret).now()
    assert verify_totp_code(secret, current_code) is True
    assert verify_totp_code(secret, "000000") is False or current_code == "000000"

    plain_codes, hashed_codes = generate_recovery_codes(count=4)
    assert len(plain_codes) == 4
    matched, remaining = consume_recovery_code(plain_codes[0], hashed_codes)
    assert matched is True
    assert len(remaining) == 3
    matched_again, _ = consume_recovery_code(plain_codes[0], remaining)
    assert matched_again is False


@pytest.mark.unit
def test_email_otp_session_csrf_hmac_and_rate_limiter():
    code = generate_email_otp()
    assert len(code) == 6 and code.isdigit()

    secret = "test-secret-key-for-sessions-123456"
    token = create_session_token({"uid": 1, "role": "admin", "sid": "s1"}, secret)
    decoded = decode_session_token(token, secret, max_age=3600)
    assert decoded is not None and decoded["uid"] == 1

    csrf = create_csrf_token("s1", secret)
    assert verify_csrf_token(csrf, "s1", secret) is True
    assert verify_csrf_token(csrf, "other-session", secret) is False

    import hashlib
    import hmac

    payload = b'{"action":"opened"}'
    sig = "sha256=" + hmac.new(b"hooksecret", payload, hashlib.sha256).hexdigest()
    assert verify_github_signature(payload, sig, "hooksecret") is True
    assert verify_github_signature(payload, "sha256=deadbeef", "hooksecret") is False

    limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=60)
    assert limiter.allow("10.0.0.5") is True
    assert limiter.allow("10.0.0.5") is True
    assert limiter.allow("10.0.0.5") is False


@pytest.mark.unit
def test_storage_health_and_raw_payload_retention_purge():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(bind=engine)()
    try:
        repo = Repository(full_name="bytedump/api")
        session.add(repo)
        session.flush()

        old_scan = Scan(
            repository_id=repo.id,
            tool_name="semgrep",
            category="sast",
            raw_payload='{"runs": []}',
            raw_payload_bytes=13,
            started_at=datetime.now(UTC) - timedelta(days=120),
            completed_at=datetime.now(UTC) - timedelta(days=120),
        )
        fresh_scan = Scan(
            repository_id=repo.id,
            tool_name="trivy",
            category="sca",
            raw_payload='{"Results": []}',
            raw_payload_bytes=15,
            started_at=datetime.now(UTC) - timedelta(days=5),
            completed_at=datetime.now(UTC) - timedelta(days=5),
        )
        session.add_all([old_scan, fresh_scan])
        session.add(
            RetentionSetting(
                raw_payload_retention_days=90,
                auto_purge_enabled=True,
                disk_alert_threshold_percent=1,  # Trigger alert intentionally
                db_alert_threshold_mb=4096,
            )
        )
        session.commit()

        health = get_storage_health(session, Settings())
        assert health["scans_with_raw_payload"] == 2
        assert len(health["alerts"]) >= 1  # Disk threshold of 1% triggers warning

        purged = purge_expired_raw_payloads(session, retention_days=90)
        assert purged == 1
        session.refresh(old_scan)
        session.refresh(fresh_scan)
        assert old_scan.raw_payload is None
        assert old_scan.raw_purged_at is not None
        assert fresh_scan.raw_payload is not None
    finally:
        session.close()
        engine.dispose()
