import json
from datetime import UTC, datetime, timedelta

import pyotp
import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.db.session import Base, create_db_engine, reset_db_engine
from app.main import create_app


@pytest.fixture()
def client(tmp_path):
    db_path = tmp_path / "integration_test.db"
    db_url = f"sqlite:///{db_path}"
    reset_db_engine(db_url)
    engine = create_db_engine(db_url)
    Base.metadata.create_all(bind=engine)
    engine.dispose()

    settings = Settings(
        database_url=db_url,
        secret_key="integration-test-secret-key-at-least-32-chars",
        ai_provider="mock",
        ai_allow_external=False,
        rate_limit_login_per_minute=100,
    )
    app = create_app(settings=settings)
    with TestClient(app) as tc:
        yield tc
    reset_db_engine(None)


@pytest.mark.integration
def test_end_to_end_setup_auth_2fa_ingest_gate_exception_and_ai(client: TestClient):
    # 1. Health endpoint works before setup
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"

    # 2. First-run admin bootstrap succeeds once, then locks forever
    setup_resp = client.post(
        "/api/v1/setup",
        json={
            "username": "secadmin",
            "email": "secadmin@corp.local",
            "full_name": "Security Admin",
            "password": "AdminPassword!2026",
        },
    )
    assert setup_resp.status_code == 201

    locked_resp = client.post(
        "/api/v1/setup",
        json={
            "username": "intruder",
            "email": "intruder@corp.local",
            "full_name": "Intruder",
            "password": "IntruderPassword!2026",
        },
    )
    assert locked_resp.status_code == 409

    # 3. Login as admin and enable TOTP 2FA
    login_resp = client.post(
        "/api/v1/auth/login",
        json={"username": "secadmin", "password": "AdminPassword!2026"},
    )
    assert login_resp.status_code == 200
    assert login_resp.json()["requires_2fa"] is False

    totp_setup = client.post("/api/v1/auth/2fa/totp/setup")
    assert totp_setup.status_code == 200
    secret = totp_setup.json()["secret"]
    assert "<svg" in totp_setup.json()["qr_svg"]

    totp_code = pyotp.TOTP(secret).now()
    enable_resp = client.post("/api/v1/auth/2fa/totp/enable", json={"code": totp_code})
    assert enable_resp.status_code == 200
    assert len(enable_resp.json()["recovery_codes"]) == 8

    # Logout and verify 2FA challenge is now enforced
    client.post("/api/v1/auth/logout")
    login_2fa = client.post(
        "/api/v1/auth/login",
        json={"username": "secadmin", "password": "AdminPassword!2026"},
    )
    assert login_2fa.status_code == 200
    assert login_2fa.json()["requires_2fa"] is True
    assert login_2fa.json()["method"] == "totp"

    verify_resp = client.post(
        "/api/v1/auth/verify-2fa",
        json={"code": pyotp.TOTP(secret).now()},
    )
    assert verify_resp.status_code == 200
    assert verify_resp.json()["authenticated"] is True

    # 4. Create repository & scoped API token + create a developer user
    repo_resp = client.post(
        "/api/v1/repositories",
        json={
            "full_name": "bytedump/checkout-api",
            "criticality": "critical",
            "exposure": "internet_facing",
            "owner_team": "payments",
        },
    )
    assert repo_resp.status_code == 201
    repo_id = repo_resp.json()["id"]

    tok_resp = client.post(
        f"/api/v1/repositories/{repo_id}/tokens",
        json={"name": "github-actions-intranet"},
    )
    assert tok_resp.status_code == 201
    api_token = tok_resp.json()["token"]
    assert api_token.startswith("rl_")

    dev_resp = client.post(
        "/api/v1/admin/users",
        json={
            "username": "dev_alice",
            "email": "alice@corp.local",
            "full_name": "Alice Dev",
            "password": "AlicePassword!2026",
            "role": "developer",
            "repository_ids": [repo_id],
        },
    )
    assert dev_resp.status_code == 201

    # 5. Ingest a GitHub Actions PR event + Gitleaks secret scan using Bearer token
    headers = {"Authorization": f"Bearer {api_token}"}
    ev_resp = client.post(
        "/api/v1/ingest/git-event",
        headers=headers,
        json={
            "repository": "bytedump/checkout-api",
            "event_type": "pull_request",
            "action": "opened",
            "actor": "dev_alice",
            "branch": "feat/stripe-webhook",
            "base_branch": "main",
            "commit_sha": "deadbeef123456",
            "pr_number": 17,
            "title": "Add Stripe webhook handler",
            "status": "failure",
            "workflow_name": "ASPM Security Scan",
            "error_summary": "Gitleaks found exposed API key",
        },
    )
    assert ev_resp.status_code == 201

    gitleaks_report = json.dumps(
        [
            {
                "RuleID": "aws-access-token",
                "Description": "AWS Access Key leaked in .env",
                "File": ".env",
                "StartLine": 2,
                "EndLine": 2,
                "Match": "AWS_KEY=AKIAIOSFODNN7EXAMPLE",
                "Secret": "AKIAIOSFODNN7EXAMPLE",
            }
        ]
    )
    scan_resp = client.post(
        "/api/v1/ingest/scan",
        headers=headers,
        json={
            "repository": "bytedump/checkout-api",
            "commit_sha": "deadbeef123456",
            "branch": "feat/stripe-webhook",
            "pr_number": 17,
            "actor": "dev_alice",
            "raw_payload": gitleaks_report,
            "run_ai_triage": True,
        },
    )
    assert scan_resp.status_code == 201
    scan_data = scan_resp.json()
    assert scan_data["gate_status"] == "fail"
    assert scan_data["findings_new"] == 1
    assert "BLOCKED" in scan_data["pr_comment_markdown"]

    # 6. Verify finding preserves raw evidence AND has AI triage side-by-side, with secret redacted
    findings = client.get("/api/v1/findings").json()["items"]
    assert len(findings) == 1
    finding_id = findings[0]["id"]
    detail = client.get(f"/api/v1/findings/{finding_id}").json()
    assert "AKIAIOSFODNN7EXAMPLE" not in detail["code_snippet"]
    assert detail["raw_finding"] is not None
    assert len(detail["ai_triages"]) == 1
    assert detail["ai_triages"][0]["verdict"] == "true_positive"

    # 7. Developer requests exception and CANNOT self-approve; Admin approves it
    dev_client = TestClient(client.app)
    dev_login = dev_client.post(
        "/api/v1/auth/login",
        json={"username": "dev_alice", "password": "AlicePassword!2026"},
    )
    assert dev_login.status_code == 200
    exc_resp = dev_client.post(
        f"/api/v1/findings/{finding_id}/exceptions",
        json={
            "justification": "Credential already revoked and rotated in vault.",
            "expires_at": (datetime.now(UTC) + timedelta(days=14)).isoformat(),
        },
    )
    assert exc_resp.status_code == 201
    exc_id = exc_resp.json()["id"]

    # Developer cannot approve own exception (403)
    self_approve = dev_client.post(
        f"/api/v1/exceptions/{exc_id}/decide",
        json={"decision": "approved", "decision_note": "Trying to self-approve"},
    )
    assert self_approve.status_code == 403

    # Admin approves exception
    approve_resp = client.post(
        f"/api/v1/exceptions/{exc_id}/decide",
        json={"decision": "approved", "decision_note": "Verified key rotation in AWS IAM."},
    )
    assert approve_resp.status_code == 200
    assert approve_resp.json()["status"] == "approved"

    # 8. Re-scanning same finding now passes Quality Gate because exception is active!
    rescan_resp = client.post(
        "/api/v1/ingest/scan",
        headers=headers,
        json={
            "repository": "bytedump/checkout-api",
            "commit_sha": "deadbeef999999",
            "branch": "feat/stripe-webhook",
            "pr_number": 17,
            "actor": "dev_alice",
            "raw_payload": gitleaks_report,
        },
    )
    assert rescan_resp.status_code == 201
    assert rescan_resp.json()["gate_status"] == "pass"
    assert rescan_resp.json()["findings_new"] == 0  # Deduplicated!

    # 9. Admin storage health & audit logs work
    storage = client.get("/api/v1/admin/storage").json()
    assert storage["total_scans"] == 2
    audits = client.get("/api/v1/admin/audit-logs").json()["items"]
    assert len(audits) >= 3
