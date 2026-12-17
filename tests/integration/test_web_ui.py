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
