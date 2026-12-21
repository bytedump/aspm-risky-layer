"""Integration tests for non-destructive finding auto-resolution and privacy-first PR comments."""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.db.session import Base, create_db_engine, reset_db_engine
from app.main import create_app


@pytest.fixture()
def client(tmp_path: Path) -> Iterator[TestClient]:
    db_file = tmp_path / "auto_resolve.db"
    db_url = f"sqlite:///{db_file}"
    reset_db_engine(db_url)
    engine = create_db_engine(db_url)
    Base.metadata.create_all(bind=engine)
    engine.dispose()

    settings = Settings(
        secret_key="test-secret-key-for-auto-resolve-privacy-tests-0001",
        database_url=db_url,
        ai_provider="none",
        ai_allow_external=False,
        rate_limit_login_per_minute=100,
    )
    app = create_app(settings=settings)
    with TestClient(app) as tc:
        yield tc
    reset_db_engine(None)


def _trivy_payload_with_vulns() -> str:
    return json.dumps(
        {
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": "app2/requirements.txt",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2026-99991",
                            "PkgName": "pillow",
                            "InstalledVersion": "11.1.0",
                            "FixedVersion": "13.0.0",
                            "Severity": "CRITICAL",
                            "Title": "Pillow: Heap buffer overflow in _tiffWriteProc",
                            "Description": "Critical overflow when processing untrusted image.",
                        },
                        {
                            "VulnerabilityID": "CVE-2026-99992",
                            "PkgName": "pillow",
                            "InstalledVersion": "11.1.0",
                            "FixedVersion": "13.0.0",
                            "Severity": "HIGH",
                            "Title": "Pillow: DoS in crafted APNG",
                            "Description": "High severity DoS.",
                        },
                    ],
                }
            ],
        }
    )


def _trivy_clean_payload() -> str:
    return json.dumps({"SchemaVersion": 2, "Results": []})


@pytest.mark.integration
def test_auto_resolve_preserves_history_and_default_pr_comment_is_private(
    client: TestClient,
) -> None:
    # 1. Bootstrap admin, login, create repository and ingestion token
    r_setup = client.post(
        "/api/v1/setup",
        json={
            "username": "manager",
            "email": "manager@corp.local",
            "full_name": "Security Manager",
            "password": "StrongManagerPassword#2026",
        },
    )
    assert r_setup.status_code == 201

    r_login = client.post(
        "/api/v1/auth/login",
        json={"username": "manager", "password": "StrongManagerPassword#2026"},
    )
    assert r_login.status_code == 200

    r_repo = client.post(
        "/api/v1/repositories",
        json={
            "full_name": "bytedump/cofre-aurum-private",
            "criticality": "critical",
            "exposure": "internal",
            "default_branch": "main",
        },
    )
    assert r_repo.status_code == 201
    repo_id = r_repo.json()["id"]

    r_tok = client.post(f"/api/v1/repositories/{repo_id}/tokens", json={"name": "ci"})
    assert r_tok.status_code == 201
    token = r_tok.json()["token"]
    auth_headers = {"Authorization": f"Bearer {token}"}

    # 2. Ingest Trivy scan with 1 Critical + 1 High on main -> BLOCKED + private PR comment
    r_scan1 = client.post(
        "/api/v1/ingest/scan",
        headers=auth_headers,
        json={
            "repository": "bytedump/cofre-aurum-private",
            "commit_sha": "1111111",
            "branch": "main",
            "raw_payload": _trivy_payload_with_vulns(),
        },
    )
    assert r_scan1.status_code == 201
    d1 = r_scan1.json()
    assert d1["gate_status"] == "fail"
    assert d1["findings_total"] == 2
    assert d1["findings_resolved"] == 0

    # Server PR comment MUST be private by default (no titles, CVEs, package names, or counts)
    pr_md = d1["pr_comment_markdown"]
    assert "BLOCKED" in pr_md
    for leaked in ("Pillow", "CVE-2026-99991", "app2/requirements.txt", "trivy", "2 total"):
        assert leaked not in pr_md

    # 3. A clean Trivy scan on a non-default feature branch MUST NOT close main findings
    r_scan_branch = client.post(
        "/api/v1/ingest/scan",
        headers=auth_headers,
        json={
            "repository": "bytedump/cofre-aurum-private",
            "commit_sha": "2222222",
            "branch": "feat/experiment",
            "raw_payload": _trivy_clean_payload(),
        },
    )
    assert r_scan_branch.status_code == 201
    assert r_scan_branch.json()["findings_resolved"] == 0

    # Mark the HIGH finding as false_positive to verify auto-resolve never overrides it
    all_findings = client.get("/api/v1/findings").json()["items"]
    assert len(all_findings) == 2
    high_f = next(f for f in all_findings if f["severity"] == "high")
    crit_f = next(f for f in all_findings if f["severity"] == "critical")
    r_fp = client.patch(
        f"/api/v1/findings/{high_f['id']}/status",
        json={"status": "false_positive", "comment": "Not reachable"},
    )
    assert r_fp.status_code == 200

    # 4. Ingest clean Trivy scan (0 findings, WITHOUT tool_hint!) on main -> auto-resolves Critical
    r_scan_clean = client.post(
        "/api/v1/ingest/scan",
        headers=auth_headers,
        json={
            "repository": "bytedump/cofre-aurum-private",
            "commit_sha": "3333333",
            "branch": "main",
            "raw_payload": _trivy_clean_payload(),
        },
    )
    assert r_scan_clean.status_code == 201
    d_clean = r_scan_clean.json()
    assert d_clean["tool_name"] == "trivy"
    assert d_clean["gate_status"] == "pass"
    assert d_clean["findings_total"] == 0
    assert d_clean["findings_resolved"] == 1

    # Verify history is 100% preserved (finding NOT deleted, now status="fixed", false_positive untouched)
    after_findings = client.get("/api/v1/findings").json()["items"]
    assert len(after_findings) == 2
    crit_after = next(f for f in after_findings if f["id"] == crit_f["id"])
    high_after = next(f for f in after_findings if f["id"] == high_f["id"])
    assert crit_after["status"] == "fixed"
    assert high_after["status"] == "false_positive"

    # Dashboard shows 0 open critical and shows the Fixed / Resolved count
    dash_html = client.get("/").text
    assert "Resolved / Fixed" in dash_html
    detail_html = client.get(f"/findings/{crit_f['id']}").text
    assert "auto_resolved" in detail_html

    # 5. If the vulnerability reappears in a later scan, it reopens cleanly (fixed -> new)
    r_reopen = client.post(
        "/api/v1/ingest/scan",
        headers=auth_headers,
        json={
            "repository": "bytedump/cofre-aurum-private",
            "commit_sha": "4444444",
            "branch": "main",
            "raw_payload": _trivy_payload_with_vulns(),
        },
    )
    assert r_reopen.status_code == 201
    crit_reopened = client.get(f"/api/v1/findings/{crit_f['id']}").json()
    assert crit_reopened["status"] == "new"
