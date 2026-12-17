import json

import pytest

from app.core.redaction import redact_secrets
from app.ingestion.fingerprint import compute_fingerprint
from app.ingestion.parsers import ParseError, parse_scanner_report


@pytest.mark.unit
def test_redact_secrets_masks_tokens_keys_and_passwords():
    raw = (
        "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n"
        "GITHUB_TOKEN=ghp_1234567890abcdefghijklmnopqrstuv1234\n"
        "DATABASE_URL=postgresql://admin:Sup3rS3cret!@db:5432/prod\n"
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEAtoken\n-----END RSA PRIVATE KEY-----\n"
    )
    redacted = redact_secrets(raw)
    assert "AKIAIOSFODNN7EXAMPLE" not in redacted
    assert "ghp_1234567890abcdefghijklmnopqrstuv1234" not in redacted
    assert "Sup3rS3cret!" not in redacted
    assert "MIIEpAIBAAKCAQEAtoken" not in redacted
    assert "[REDACTED]" in redacted


@pytest.mark.unit
def test_parse_sarif_semgrep_extracts_metadata_and_redacts():
    sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Semgrep",
                        "rules": [
                            {
                                "id": "python.lang.security.audit.sqli",
                                "shortDescription": {"text": "Potential SQL Injection"},
                                "properties": {
                                    "tags": ["CWE-89", "security"],
                                    "security-severity": "9.1",
                                },
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "python.lang.security.audit.sqli",
                        "level": "error",
                        "message": {"text": "User input concatenated into SQL query."},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "./app/db/query.py"},
                                    "region": {
                                        "startLine": 42,
                                        "endLine": 44,
                                        "snippet": {
                                            "text": 'cursor.execute("SELECT * FROM u WHERE k=" + "AKIAIOSFODNN7EXAMPLE")'
                                        },
                                    },
                                }
                            }
                        ],
                    }
                ],
            }
        ],
    }

    findings = parse_scanner_report(json.dumps(sarif))
    assert len(findings) == 1
    f = findings[0]
    assert f.tool_name == "semgrep"
    assert f.category == "sast"
    assert f.severity == "critical"
    assert f.cwe_id == "CWE-89"
    assert f.cvss_score == pytest.approx(9.1)
    assert f.file_path == "app/db/query.py"
    assert f.line_start == 42
    assert "AKIAIOSFODNN7EXAMPLE" not in f.code_snippet
    assert len(f.fingerprint) == 64


@pytest.mark.unit
def test_parse_trivy_json_handles_sca_container_and_misconfig():
    trivy_payload = {
        "SchemaVersion": 2,
        "ArtifactName": "aspm-api:latest",
        "ArtifactType": "container_image",
        "Results": [
            {
                "Target": "aspm-api:latest (debian 12.5)",
                "Class": "os-pkgs",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-3094",
                        "PkgName": "xz-utils",
                        "InstalledVersion": "5.6.0",
                        "FixedVersion": "5.6.1",
                        "Severity": "CRITICAL",
                        "Title": "XZ Utils backdoor",
                        "Description": "Malicious backdoor in liblzma.",
                        "CweIDs": ["CWE-506"],
                        "CVSS": {"nvd": {"V3Score": 10.0}},
                    }
                ],
            },
            {
                "Target": "Dockerfile",
                "Class": "config",
                "Misconfigurations": [
                    {
                        "ID": "DS002",
                        "Title": "Image user should not be root",
                        "Description": "Running containers as root increases blast radius.",
                        "Severity": "HIGH",
                        "CauseMetadata": {"StartLine": 12, "EndLine": 12},
                    }
                ],
            },
        ],
    }

    findings = parse_scanner_report(json.dumps(trivy_payload))
    assert len(findings) == 2
    vuln = next(item for item in findings if item.cve_id == "CVE-2024-3094")
    misconf = next(item for item in findings if item.rule_id == "DS002")
    assert vuln.category == "container"
    assert vuln.package_name == "xz-utils"
    assert vuln.fixed_version == "5.6.1"
    assert vuln.cvss_score == pytest.approx(10.0)
    assert misconf.category == "iac"
    assert misconf.severity == "high"


@pytest.mark.unit
def test_cross_scanner_cve_deduplication_matches_trivy_and_osv():
    trivy_sca = {
        "SchemaVersion": 2,
        "ArtifactType": "filesystem",
        "Results": [
            {
                "Target": "requirements.txt",
                "Class": "lang-pkgs",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-12345",
                        "PkgName": "urllib3",
                        "InstalledVersion": "1.26.5",
                        "FixedVersion": "2.2.2",
                        "Severity": "HIGH",
                        "Title": "Redirect leak in urllib3",
                    }
                ],
            }
        ],
    }
    osv_payload = {
        "results": [
            {
                "source": {"path": "requirements.txt"},
                "packages": [
                    {
                        "package": {"name": "urllib3", "version": "1.26.5", "ecosystem": "PyPI"},
                        "vulnerabilities": [
                            {
                                "id": "GHSA-xxxx-yyyy-zzzz",
                                "aliases": ["CVE-2024-12345"],
                                "summary": "Redirect leak in urllib3",
                                "severity": [{"type": "CVSS_V3", "score": "7.5"}],
                            }
                        ],
                    }
                ],
            }
        ]
    }
    f_trivy = parse_scanner_report(json.dumps(trivy_sca))[0]
    f_osv = parse_scanner_report(json.dumps(osv_payload))[0]
    assert f_trivy.cve_id == "CVE-2024-12345"
    assert f_osv.cve_id == "CVE-2024-12345"
    assert f_trivy.fingerprint == f_osv.fingerprint


@pytest.mark.unit
def test_parse_gitleaks_hadolint_zap_nuclei_and_dependency_health():
    gitleaks = [
        {
            "RuleID": "generic-api-key",
            "Description": "Detected a Generic API Key",
            "File": ".env",
            "StartLine": 3,
            "EndLine": 3,
            "Match": "API_KEY=ghp_superSecretTokenValue1234567890abcd",
            "Secret": "ghp_superSecretTokenValue1234567890abcd",
        }
    ]
    hadolint = [
        {
            "code": "DL3002",
            "file": "Dockerfile",
            "line": 8,
            "level": "warning",
            "message": "Last USER should not be root",
        }
    ]
    zap = {
        "site": [
            {
                "@name": "http://app:8000",
                "alerts": [
                    {
                        "pluginid": "10038",
                        "alert": "Content Security Policy (CSP) Header Not Set",
                        "riskcode": "2",
                        "cweid": "693",
                        "desc": "<p>CSP header missing.</p>",
                        "instances": [{"uri": "http://app:8000/login"}],
                    }
                ],
            }
        ]
    }
    nuclei_jsonl = json.dumps(
        {
            "template-id": "exposed-env-file",
            "matched-at": "http://app:8000/.env",
            "info": {
                "name": "Exposed .env File",
                "severity": "high",
                "description": ".env file publicly readable",
                "classification": {"cwe-id": ["CWE-200"]},
            },
        }
    )
    dep_health = {
        "tool": "dependency-health",
        "packages": [
            {
                "name": "requests",
                "version": "2.25.0",
                "latest_version": "2.32.3",
                "status": "outdated",
                "file_path": "requirements.txt",
            },
            {
                "name": "unused-legacy-lib",
                "version": "0.9.1",
                "status": "orphan",
                "file_path": "requirements.txt",
            },
        ],
    }

    gl_res = parse_scanner_report(json.dumps(gitleaks))
    assert gl_res[0].category == "secrets"
    assert gl_res[0].severity == "critical"
    assert "ghp_superSecretTokenValue1234567890abcd" not in gl_res[0].code_snippet

    hl_res = parse_scanner_report(json.dumps(hadolint))
    assert hl_res[0].tool_name == "hadolint"
    assert hl_res[0].category == "container"

    zap_res = parse_scanner_report(json.dumps(zap))
    assert zap_res[0].tool_name == "owasp-zap"
    assert zap_res[0].category == "dast"
    assert zap_res[0].cwe_id == "CWE-693"

    nuc_res = parse_scanner_report(nuclei_jsonl)
    assert nuc_res[0].tool_name == "nuclei"
    assert nuc_res[0].category == "dast"
    assert nuc_res[0].severity == "high"

    dh_res = parse_scanner_report(json.dumps(dep_health))
    assert len(dh_res) == 2
    assert {item.package_status for item in dh_res} == {"outdated", "orphan"}


@pytest.mark.unit
def test_parse_invalid_payload_raises_parse_error():
    with pytest.raises(ParseError):
        parse_scanner_report("not valid json at all {{{")


@pytest.mark.unit
def test_compute_fingerprint_is_deterministic():
    fp1 = compute_fingerprint(
        category="sast",
        rule_id="rule.sqli",
        file_path="./app/api.py",
        cve_id="",
        package_name="",
        snippet_or_location="line:42",
    )
    fp2 = compute_fingerprint(
        category="sast",
        rule_id="rule.sqli",
        file_path="app/api.py",
        cve_id="",
        package_name="",
        snippet_or_location="line:42",
    )
    assert fp1 == fp2
