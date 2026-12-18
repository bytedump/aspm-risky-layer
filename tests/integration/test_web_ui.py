import re

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.db.session import Base, create_db_engine, reset_db_engine
from app.main import create_app


@pytest.fixture()
def web_client(tmp_path):
    db_path = tmp_path / "web_ui_test.db"
    db_url = f"sqlite:///{db_path}"
    reset_db_engine(db_url)
    engine = create_db_engine(db_url)
    Base.metadata.create_all(bind=engine)
    engine.dispose()

    settings = Settings(
        database_url=db_url,
        secret_key="web-ui-test-secret-key-with-at-least-32-chars",
        ai_provider="mock",
        ai_allow_external=False,
    )
    app = create_app(settings=settings)
    with TestClient(app) as tc:
        yield tc
    reset_db_engine(None)


def _extract_csrf(html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match is not None, "CSRF token input not found in HTML"
    return match.group(1)


@pytest.mark.integration
def test_web_ui_setup_dashboard_csrf_and_all_pages(web_client: TestClient):
    # Empty DB redirects / -> /setup
    r = web_client.get("/", follow_redirects=False)
    assert r.status_code == 303
    assert r.headers["location"] == "/setup"

    setup_html = web_client.get("/setup").text
    assert "Initial Admin Bootstrap" in setup_html

    # Complete bootstrap via form
    resp = web_client.post(
        "/setup",
        data={
            "username": "rootadmin",
            "full_name": "Root Admin",
            "email": "root@corp.local",
            "password": "SuperSecurePassword!2026",
        },
        follow_redirects=True,
    )
    assert resp.status_code == 200
    assert "Security Posture Overview" in resp.text
    csrf = _extract_csrf(resp.text)

    # Rejects forged POST without valid CSRF token
    bad_csrf = web_client.post(
        "/repositories",
        data={
            "full_name": "bytedump/forged",
            "criticality": "high",
            "exposure": "internal",
            "owner_team": "sec",
            "csrf_token": "forged-invalid-token",
        },
    )
    assert bad_csrf.status_code == 403

    # Valid CSRF creates repo and renders all core console pages cleanly
    ok_repo = web_client.post(
        "/repositories",
        data={
            "full_name": "bytedump/core-service",
            "criticality": "critical",
            "exposure": "internet_facing",
            "owner_team": "appsec",
            "csrf_token": csrf,
        },
        follow_redirects=True,
    )
    assert ok_repo.status_code == 200
    assert "bytedump/core-service" in ok_repo.text

    for path in ("/events", "/findings", "/policies", "/exceptions", "/account/security", "/admin"):
        page = web_client.get(path)
        assert page.status_code == 200, f"Failed rendering {path}"
        assert "ASPM Risky Layer" in page.text


@pytest.mark.integration
def test_web_ui_blocks_idor_across_repositories_and_enforces_login_rate_limit(tmp_path):
    import json
    from datetime import UTC, datetime, timedelta

    db_path = tmp_path / "web_sec_test.db"
    db_url = f"sqlite:///{db_path}"
    reset_db_engine(db_url)
    engine = create_db_engine(db_url)
    Base.metadata.create_all(bind=engine)
    engine.dispose()

    settings = Settings(
        database_url=db_url,
        secret_key="web-sec-test-secret-key-with-at-least-32-chars",
        ai_provider="mock",
        ai_allow_external=False,
        rate_limit_login_per_minute=3,
    )
    app = create_app(settings=settings)

    with TestClient(app) as admin_client:
        # Setup admin + 2 repos + 1 finding in repo B + exception in repo B + developer with ONLY repo A
        assert admin_client.post(
            "/api/v1/setup",
            json={
                "username": "secadmin",
                "email": "admin@corp.local",
                "full_name": "Sec Admin",
                "password": "AdminPassword!2026",
            },
        ).status_code == 201
        assert admin_client.post(
            "/api/v1/auth/login",
            json={"username": "secadmin", "password": "AdminPassword!2026"},
        ).status_code == 200

        repo_a = admin_client.post(
            "/api/v1/repositories",
            json={"full_name": "corp/repo-a", "criticality": "medium", "exposure": "internal"},
        ).json()["id"]
        admin_client.post(
            "/api/v1/repositories",
            json={"full_name": "corp/repo-b-secret", "criticality": "critical", "exposure": "internal"},
        )

        admin_client.post(
            "/api/v1/admin/users",
            json={
                "username": "dev_a",
                "email": "deva@corp.local",
                "full_name": "Dev A",
                "password": "DevAPassword!2026",
                "role": "developer",
                "repository_ids": [repo_a],
            },
        )

        scan_resp = admin_client.post(
            "/api/v1/ingest/scan",
            json={
                "repository": "corp/repo-b-secret",
                "branch": "main",
                "raw_payload": json.dumps(
                    [
                        {
                            "RuleID": "generic-secret",
                            "Description": "Secret in repo B",
                            "File": ".env",
                            "StartLine": 1,
                            "Match": "KEY=AKIAIOSFODNN7EXAMPLE",
                            "Secret": "AKIAIOSFODNN7EXAMPLE",
                        }
                    ]
                ),
            },
        )
        assert scan_resp.status_code == 201
        finding_b_id = admin_client.get("/api/v1/findings").json()["items"][0]["id"]
        admin_client.post(
            f"/api/v1/findings/{finding_b_id}/exceptions",
            json={
                "justification": "Confidential repo B justification",
                "expires_at": (datetime.now(UTC) + timedelta(days=10)).isoformat(),
            },
        )

    # Developer A logs in via web UI and attempts cross-repo IDOR on repo B's finding & exceptions
    with TestClient(app) as dev_client:
        login_res = dev_client.post(
            "/login",
            data={"username": "dev_a", "password": "DevAPassword!2026"},
            follow_redirects=True,
        )
        assert login_res.status_code == 200
        csrf = _extract_csrf(login_res.text)

        # Must be blocked (403) immediately on GET and ALL POST mutations for repo B's finding
        assert dev_client.get(f"/findings/{finding_b_id}").status_code == 403
        assert (
            dev_client.post(
                f"/findings/{finding_b_id}/status",
                data={"status": "false_positive", "comment": "idor", "csrf_token": csrf},
                follow_redirects=False,
            ).status_code
            == 403
        )
        assert (
            dev_client.post(
                f"/findings/{finding_b_id}/ai-triage",
                data={"csrf_token": csrf},
                follow_redirects=False,
            ).status_code
            == 403
        )
        assert (
            dev_client.post(
                f"/findings/{finding_b_id}/ai-feedback",
                data={"agreement": "agreed", "csrf_token": csrf},
                follow_redirects=False,
            ).status_code
            == 403
        )
        assert (
            dev_client.post(
                f"/findings/{finding_b_id}/exceptions",
                data={"justification": "idor exc", "expires_days": 10, "csrf_token": csrf},
                follow_redirects=False,
            ).status_code
            == 403
        )

        # Exceptions page must NOT leak repo B's confidential exception
        exc_html = dev_client.get("/exceptions").text
        assert "Confidential repo B justification" not in exc_html

    # HTML /login brute-force rate limit (limit=2 per minute; dev_a used 1 above)
    with TestClient(app) as attacker:
        r1 = attacker.post("/login", data={"username": "secadmin", "password": "wrong1"})
        assert r1.status_code == 401
        r2 = attacker.post("/login", data={"username": "secadmin", "password": "wrong2"})
        assert r2.status_code == 429

    reset_db_engine(None)
