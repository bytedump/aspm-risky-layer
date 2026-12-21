"""Unit tests for scripts/aspm_ci_client.py — privacy-first default redaction."""

from __future__ import annotations

import io
import json
import urllib.error
from pathlib import Path
from typing import Any

import pytest

from scripts import aspm_ci_client


class _FakeResponse:
    def __init__(self, payload: dict[str, Any]) -> None:
        self._body = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


@pytest.mark.unit
def test_default_mode_is_private_and_omits_all_vulnerability_details(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """By default (with zero flags), GitHub logs and PR comments must expose zero details."""
    report = tmp_path / "bandit.sarif"
    report.write_text('{"version": "2.1.0", "runs": []}', encoding="utf-8")
    comment_out = tmp_path / "pr-comment.md"

    sensitive_comment = (
        "## ASPM Risky Layer — Quality Gate: **BLOCKED**\n\n"
        "- **Repository:** `org/repo` | **Scanner:** `bandit`\n"
        "- **Findings in scan:** 4 total (2 new)\n"
        "### Blocking Findings\n"
        "- `[CRITICAL]` **SQL Injection in app/db/users.py:88** (sast) — Rule: *Block critical*\n"
    )
    response_payload = {
        "scan_id": 42,
        "tool_name": "bandit",
        "findings_total": 4,
        "findings_new": 2,
        "gate_status": "fail",
        "pr_comment_markdown": sensitive_comment,
    }

    monkeypatch.delenv("ASPM_VERBOSE_LOCAL", raising=False)
    monkeypatch.setattr(
        aspm_ci_client.urllib.request,
        "urlopen",
        lambda req, timeout=60: _FakeResponse(response_payload),
    )
    monkeypatch.setattr(
        "sys.argv",
        [
            "aspm_ci_client.py",
            "--aspm-url",
            "https://aspm.internal.corp:8443",
            "--token",
            "aspm_secret_token_123",
            "--repo",
            "org/repo",
            "--report",
            str(report),
            "--comment-out",
            str(comment_out),
        ],
    )

    exit_code = aspm_ci_client.main()
    captured = capsys.readouterr()

    assert exit_code == 1
    written_comment = comment_out.read_text(encoding="utf-8")
    assert "BLOCKED" in written_comment
    assert "ASPM" in written_comment
    for forbidden in (
        "SQL Injection",
        "app/db/users.py",
        "bandit",
        "scan=#42",
        "findings=4",
        "org/repo",
        "aspm.internal.corp",
        "aspm_secret_token_123",
    ):
        assert forbidden not in written_comment
        assert forbidden not in captured.out
        assert forbidden not in captured.err


@pytest.mark.unit
def test_public_safe_flag_remains_accepted_for_backwards_compatibility(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    report = tmp_path / "semgrep.sarif"
    report.write_text('{"version": "2.1.0", "runs": []}', encoding="utf-8")
    comment_out = tmp_path / "pr-comment.md"

    response_payload = {
        "scan_id": 99,
        "tool_name": "semgrep",
        "findings_total": 0,
        "findings_new": 0,
        "gate_status": "pass",
        "pr_comment_markdown": "detailed markdown with semgrep info",
    }

    monkeypatch.setattr(
        aspm_ci_client.urllib.request,
        "urlopen",
        lambda req, timeout=60: _FakeResponse(response_payload),
    )
    monkeypatch.setattr(
        "sys.argv",
        [
            "aspm_ci_client.py",
            "--aspm-url",
            "http://127.0.0.1:8080",
            "--token",
            "aspm_tok",
            "--repo",
            "org/repo",
            "--report",
            str(report),
            "--comment-out",
            str(comment_out),
            "--public-safe",
        ],
    )

    exit_code = aspm_ci_client.main()
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "PASSED" in captured.out
    assert "semgrep" not in captured.out
    written_comment = comment_out.read_text(encoding="utf-8")
    assert "PASSED" in written_comment
    assert "semgrep" not in written_comment


@pytest.mark.unit
def test_default_mode_suppresses_http_and_network_error_details(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    report = tmp_path / "trivy.json"
    report.write_text('{"Results": []}', encoding="utf-8")
    monkeypatch.delenv("ASPM_VERBOSE_LOCAL", raising=False)

    def _raise_http_error(req: object, timeout: int = 60) -> object:
        raise urllib.error.HTTPError(
            url="https://10.10.20.50:8443/api/v1/ingest/scan",
            code=403,
            msg="Forbidden",
            hdrs={},  # type: ignore[arg-type]
            fp=io.BytesIO(b'{"detail":"Token scoped to corp/secret-repo"}'),
        )

    monkeypatch.setattr(aspm_ci_client.urllib.request, "urlopen", _raise_http_error)
    monkeypatch.setattr(
        "sys.argv",
        [
            "aspm_ci_client.py",
            "--aspm-url",
            "https://10.10.20.50:8443",
            "--token",
            "aspm_tok",
            "--repo",
            "org/repo",
            "--report",
            str(report),
        ],
    )

    exit_code = aspm_ci_client.main()
    captured = capsys.readouterr()

    assert exit_code == 2
    assert "403" in captured.err
    assert "corp/secret-repo" not in captured.err
    assert "10.10.20.50" not in captured.err

    def _raise_url_error(req: object, timeout: int = 60) -> object:
        raise urllib.error.URLError("Connection refused to https://aspm-intranet.local:8443")

    monkeypatch.setattr(aspm_ci_client.urllib.request, "urlopen", _raise_url_error)
    exit_code_net = aspm_ci_client.main()
    captured_net = capsys.readouterr()

    assert exit_code_net == 2
    assert "aspm-intranet.local" not in captured_net.err


@pytest.mark.unit
def test_explicit_verbose_local_flag_shows_detailed_output_only_when_opted_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    report = tmp_path / "bandit.sarif"
    report.write_text('{"version": "2.1.0", "runs": []}', encoding="utf-8")
    comment_out = tmp_path / "pr-comment.md"

    detailed_md = "## ASPM Risky Layer — Quality Gate: **WARN**\n- Local debug detail"
    response_payload = {
        "scan_id": 7,
        "tool_name": "bandit",
        "findings_total": 1,
        "findings_new": 1,
        "findings_resolved": 2,
        "gate_status": "warn",
        "pr_comment_markdown": detailed_md,
    }

    monkeypatch.delenv("ASPM_VERBOSE_LOCAL", raising=False)
    monkeypatch.setattr(
        aspm_ci_client.urllib.request,
        "urlopen",
        lambda req, timeout=60: _FakeResponse(response_payload),
    )
    monkeypatch.setattr(
        "sys.argv",
        [
            "aspm_ci_client.py",
            "--aspm-url",
            "http://127.0.0.1:8080",
            "--token",
            "aspm_tok",
            "--repo",
            "corp/private-app",
            "--report",
            str(report),
            "--comment-out",
            str(comment_out),
            "--verbose-local",
        ],
    )

    exit_code = aspm_ci_client.main()
    captured = capsys.readouterr()

    assert exit_code == 0
    assert "scan=#7" in captured.out
    assert "tool=bandit" in captured.out
    assert "findings=1 (new=1, resolved=2)" in captured.out
    assert comment_out.read_text(encoding="utf-8") == detailed_md
