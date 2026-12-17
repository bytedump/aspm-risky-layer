#!/usr/bin/env python3
"""Optional standalone test-drive seeder for evaluating ASPM Risky Layer.

Keeps production application code 100% clean: this script calls the real REST API
to bootstrap a demo environment with realistic repositories, Git/GitHub events,
multi-scanner SARIF/JSON reports (Semgrep, Trivy, Gitleaks, Hadolint, OSV, ZAP,
Nuclei, Outdated/Orphan packages), deterministic Quality Gate evaluations, and
AI pre-triage.

DO NOT run against a production database.
"""

from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime, timedelta

import httpx


def _demo_reports() -> list[tuple[str, str, str, int | None, str]]:
    """Return (repo_name, branch, commit_sha, pr_number, raw_report_json)."""
    semgrep_sarif = json.dumps(
        {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "Semgrep",
                            "rules": [
                                {
                                    "id": "python.sqlalchemy.security.sqli-raw-concat",
                                    "shortDescription": {"text": "SQL Injection via raw query concatenation"},
                                    "properties": {
                                        "tags": ["CWE-89", "OWASP-A03"],
                                        "security-severity": "9.1",
                                    },
                                },
                                {
                                    "id": "python.flask.security.audit.debug-enabled",
                                    "shortDescription": {"text": "Debug mode enabled in WSGI entrypoint"},
                                    "properties": {
                                        "tags": ["CWE-489"],
                                        "security-severity": "5.3",
                                    },
                                },
                            ],
                        }
                    },
                    "results": [
                        {
                            "ruleId": "python.sqlalchemy.security.sqli-raw-concat",
                            "level": "error",
                            "message": {
                                "text": "Untrusted order_id concatenated directly into SQL query."
                            },
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "app/orders/repository.py"},
                                        "region": {
                                            "startLine": 88,
                                            "endLine": 90,
                                            "snippet": {
                                                "text": 'db.execute("SELECT * FROM orders WHERE id=" + order_id)'
                                            },
                                        },
                                    }
                                }
                            ],
                        },
                        {
                            "ruleId": "python.flask.security.audit.debug-enabled",
                            "level": "warning",
                            "message": {"text": "debug=True exposes interactive Werkzeug debugger."},
                            "locations": [
                                {
                                    "physicalLocation": {
                                        "artifactLocation": {"uri": "app/wsgi.py"},
                                        "region": {"startLine": 14, "endLine": 14},
                                    }
                                }
                            ],
                        },
                    ],
                }
            ],
        }
    )

    gitleaks_json = json.dumps(
        [
            {
                "RuleID": "aws-access-token",
                "Description": "AWS Access Key leaked in .env.staging",
                "File": ".env.staging",
                "StartLine": 4,
                "EndLine": 4,
                "Match": "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
                "Secret": "AKIAIOSFODNN7EXAMPLE",
            }
        ]
    )

    trivy_image_json = json.dumps(
        {
            "SchemaVersion": 2,
            "ArtifactName": "payments-api:1.4.2",
            "ArtifactType": "container_image",
            "Results": [
                {
                    "Target": "payments-api:1.4.2 (debian 12.4)",
                    "Class": "os-pkgs",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2024-6387",
                            "PkgName": "openssh-server",
                            "InstalledVersion": "9.2p1",
                            "FixedVersion": "9.8p1",
                            "Severity": "CRITICAL",
                            "Title": "OpenSSH regreSSHion Remote Code Execution",
                            "Description": "Signal handler race condition in sshd.",
                            "CweIDs": ["CWE-362"],
                            "CVSS": {"nvd": {"V3Score": 9.8}},
                        }
                    ],
                },
                {
                    "Target": "Dockerfile",
                    "Class": "config",
                    "Misconfigurations": [
                        {
                            "ID": "DS002",
                            "Title": "Container image should not run as root",
                            "Description": "Add a non-root USER instruction in Dockerfile.",
                            "Severity": "HIGH",
                            "CauseMetadata": {"StartLine": 18, "EndLine": 18},
                        }
                    ],
                },
            ],
        }
    )

    hadolint_json = json.dumps(
        [
            {
                "code": "DL3025",
                "file": "Dockerfile",
                "line": 22,
                "level": "warning",
                "message": "Use JSON notation for CMD and ENTRYPOINT arguments",
            }
        ]
    )

    dep_health_json = json.dumps(
        {
            "tool": "dependency-health",
            "packages": [
                {
                    "name": "urllib3",
                    "version": "1.26.12",
                    "latest_version": "2.2.3",
                    "status": "outdated",
                    "file_path": "requirements.txt",
                },
                {
                    "name": "legacy-xml-helper",
                    "version": "0.4.0",
                    "status": "orphan",
                    "file_path": "requirements.txt",
                },
            ],
        }
    )

    zap_json = json.dumps(
        {
            "site": [
                {
                    "@name": "https://portal.corp.local",
                    "alerts": [
                        {
                            "pluginid": "10038",
                            "alert": "Content Security Policy (CSP) Header Not Set",
                            "riskcode": "2",
                            "cweid": "693",
                            "desc": "<p>CSP header was not detected in HTTP response.</p>",
                            "solution": "<p>Configure a strict Content-Security-Policy header.</p>",
                            "instances": [{"uri": "https://portal.corp.local/login"}],
                        }
                    ],
                }
            ]
        }
    )

    return [
        ("corp/payments-api", "feat/checkout-v2", "a1b2c3d4e5f6", 42, semgrep_sarif),
        ("corp/payments-api", "feat/checkout-v2", "a1b2c3d4e5f6", 42, gitleaks_json),
        ("corp/payments-api", "feat/checkout-v2", "a1b2c3d4e5f6", 42, trivy_image_json),
        ("corp/internal-portal", "main", "9f8e7d6c5b4a", None, hadolint_json),
        ("corp/internal-portal", "main", "9f8e7d6c5b4a", None, dep_health_json),
        ("corp/internal-portal", "staging", "7c6d5e4f3a2b", 19, zap_json),
    ]


def main() -> int:
    parser = argparse.ArgumentParser(description="Seed realistic demo data into ASPM Risky Layer")
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument("--admin-user", default="admin")
    parser.add_argument("--admin-password", default="DemoAdmin!2026")
    args = parser.parse_args()

    base = args.base_url.rstrip("/")
    client = httpx.Client(base_url=base, timeout=30.0)

    health = client.get("/api/v1/health").json()
    if not health.get("initialized"):
        r = client.post(
            "/api/v1/setup",
            json={
                "username": args.admin_user,
                "email": "admin@corp.local",
                "full_name": "Intranet Security Admin",
                "password": args.admin_password,
            },
        )
        r.raise_for_status()
        print(f"[+] Created initial admin user: {args.admin_user}")

    login = client.post(
        "/api/v1/auth/login",
        json={"username": args.admin_user, "password": args.admin_password},
    )
    login.raise_for_status()

    repos_spec = [
        ("corp/payments-api", "critical", "internet_facing", "payments"),
        ("corp/internal-portal", "high", "internal", "platform"),
        ("corp/infra-terraform", "high", "restricted", "sre"),
    ]
    repo_tokens: dict[str, str] = {}
    for full_name, crit, exp, team in repos_spec:
        r = client.post(
            "/api/v1/repositories",
            json={
                "full_name": full_name,
                "criticality": crit,
                "exposure": exp,
                "owner_team": team,
            },
        )
        if r.status_code == 201:
            repo_id = r.json()["id"]
            print(f"[+] Registered repository: {full_name}")
        else:
            existing = client.get("/api/v1/repositories").json()["items"]
            repo_id = next(item["id"] for item in existing if item["full_name"] == full_name)
        tok = client.post(
            f"/api/v1/repositories/{repo_id}/tokens",
            json={"name": "demo-self-hosted-runner"},
        )
        tok.raise_for_status()
        repo_tokens[full_name] = tok.json()["token"]

    # Seed Git & GitHub Actions activity events
    now = datetime.now(UTC)
    demo_events = [
        {
            "repository": "corp/payments-api",
            "event_type": "pull_request",
            "action": "opened",
            "actor": "maria.dev",
            "branch": "feat/checkout-v2",
            "base_branch": "main",
            "commit_sha": "a1b2c3d4e5f6",
            "pr_number": 42,
            "title": "Add Pix checkout retry flow",
            "status": "failure",
            "workflow_name": "ASPM Security Pipeline",
            "error_summary": "Quality Gate BLOCKED: AWS key in .env.staging + Critical SQLi",
            "occurred_at": (now - timedelta(minutes=12)).isoformat(),
        },
        {
            "repository": "corp/internal-portal",
            "event_type": "workflow_run",
            "action": "completed",
            "actor": "lucas.sre",
            "branch": "staging",
            "commit_sha": "7c6d5e4f3a2b",
            "pr_number": 19,
            "title": "DAST Pipeline (OWASP ZAP + Nuclei)",
            "status": "success",
            "workflow_name": "ASPM DAST Pipeline",
            "occurred_at": (now - timedelta(minutes=28)).isoformat(),
        },
        {
            "repository": "corp/infra-terraform",
            "event_type": "release",
            "action": "published",
            "actor": "carla.appsec",
            "tag_name": "v2.4.0",
            "title": "Production VPC hardening release v2.4.0",
            "status": "success",
            "occurred_at": (now - timedelta(hours=2)).isoformat(),
        },
        {
            "repository": "corp/payments-api",
            "event_type": "fork",
            "action": "forked",
            "actor": "external-contributor",
            "fork_source": "external-contributor/payments-api",
            "title": "Forked repository (untrusted PR secrets restricted)",
            "status": "neutral",
            "occurred_at": (now - timedelta(hours=5)).isoformat(),
        },
    ]
    for ev in demo_events:
        tok = repo_tokens[str(ev["repository"])]
        resp = client.post(
            "/api/v1/ingest/git-event",
            headers={"Authorization": f"Bearer {tok}"},
            json=ev,
        )
        resp.raise_for_status()

    # Ingest scanner reports through real API (triggers scoring, Quality Gate, and AI triage)
    for repo_name, branch, sha, pr_num, payload in _demo_reports():
        tok = repo_tokens[repo_name]
        resp = client.post(
            "/api/v1/ingest/scan",
            headers={"Authorization": f"Bearer {tok}"},
            json={
                "repository": repo_name,
                "branch": branch,
                "commit_sha": sha,
                "pr_number": pr_num,
                "actor": "demo-runner",
                "raw_payload": payload,
                "run_ai_triage": True,
            },
        )
        resp.raise_for_status()
        res = resp.json()
        print(
            f"[+] Scan #{res['scan_id']} ({res['tool_name']} on {repo_name}): "
            f"{res['findings_total']} findings ({res['findings_new']} new) -> Gate={res['gate_status'].upper()}"
        )

    print("\n=== Demo Ready ===")
    print(f"Dashboard URL : {base}/login")
    print(f"Username      : {args.admin_user}")
    print(f"Password      : {args.admin_password}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
