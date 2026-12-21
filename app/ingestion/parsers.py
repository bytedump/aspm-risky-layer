import json
import re
from html.parser import HTMLParser
from typing import Any

from app.core.redaction import redact_secrets
from app.ingestion.fingerprint import compute_fingerprint, normalize_path
from app.ingestion.normalized import NormalizedFinding

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_CWE_RE = re.compile(r"\bCWE-\d+\b", re.IGNORECASE)


class ParseError(ValueError):
    """Raised when a scanner report cannot be parsed or is unsupported."""


class _HTMLStripper(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self._parts: list[str] = []

    def handle_data(self, data: str) -> None:
        self._parts.append(data)

    def get_text(self) -> str:
        return " ".join("".join(self._parts).split())


def _strip_html(raw: str) -> str:
    if not raw or "<" not in raw:
        return raw.strip()
    stripper = _HTMLStripper()
    stripper.feed(raw)
    return stripper.get_text()


def _normalize_severity(raw: str | None, cvss: float | None = None) -> str:
    if raw:
        val = raw.strip().lower()
        mapping = {
            "critical": "critical",
            "crit": "critical",
            "high": "high",
            "error": "high",
            "medium": "medium",
            "moderate": "medium",
            "warning": "medium",
            "warn": "medium",
            "low": "low",
            "note": "low",
            "info": "info",
            "informational": "info",
            "none": "info",
            "style": "info",
        }
        if val in mapping:
            sev = mapping[val]
            # Upgrade SARIF "error" to critical when CVSS >= 9.0
            if val == "error" and cvss is not None and cvss >= 9.0:
                return "critical"
            return sev
    if cvss is not None:
        if cvss >= 9.0:
            return "critical"
        if cvss >= 7.0:
            return "high"
        if cvss >= 4.0:
            return "medium"
        if cvss > 0.0:
            return "low"
    return "info"


def _infer_category_from_tool(tool_name: str, rule_id: str = "", file_path: str = "") -> str:
    tl = tool_name.lower()
    rl = rule_id.lower()
    fp = file_path.lower()
    if any(k in tl for k in ("gitleaks", "trufflehog", "secret")):
        return "secrets"
    if any(k in tl for k in ("zap", "nuclei", "dast")):
        return "dast"
    if any(k in tl for k in ("hadolint",)):
        return "container"
    if any(k in tl for k in ("checkov", "kics", "tfsec")):
        return "iac"
    if any(k in tl for k in ("osv", "pip-audit", "grype", "dependency", "npm-audit")):
        return "sca"
    if "trivy" in tl:
        if "dockerfile" in fp or fp.endswith((".tf", ".yaml", ".yml")):
            return "iac"
        return "sca"
    if "secret" in rl or fp.endswith(".env"):
        return "secrets"
    return "sast"


def _extract_regex(pattern: re.Pattern[str], *texts: str) -> str:
    for text in texts:
        if not text:
            continue
        match = pattern.search(text)
        if match:
            return match.group(0).upper()
    return ""


def _safe_float(val: Any) -> float | None:
    if val is None or val == "":
        return None
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


def _parse_sarif(data: dict[str, Any], tool_hint: str = "") -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    runs = data.get("runs")
    if not isinstance(runs, list):
        raise ParseError("SARIF payload missing 'runs' list.")

    for run in runs:
        if not isinstance(run, dict):
            continue
        driver = run.get("tool", {}).get("driver", {})
        tool_name = (tool_hint or driver.get("name") or "sarif-scanner").strip().lower()

        rules_map: dict[str, dict[str, Any]] = {}
        for rule in driver.get("rules", []) or []:
            if isinstance(rule, dict) and rule.get("id"):
                rules_map[str(rule["id"])] = rule

        for res in run.get("results", []) or []:
            if not isinstance(res, dict):
                continue
            rule_id = str(res.get("ruleId") or "unknown-rule")
            rule_meta = rules_map.get(rule_id, {})
            props = {
                **(rule_meta.get("properties") or {}),
                **(res.get("properties") or {}),
            }

            tags = " ".join(str(t) for t in (props.get("tags") or []))
            cvss = _safe_float(props.get("security-severity") or props.get("cvss"))
            level = str(res.get("level") or props.get("severity") or "")
            severity = _normalize_severity(level, cvss)

            msg = str((res.get("message") or {}).get("text") or "").strip()
            short_desc = str((rule_meta.get("shortDescription") or {}).get("text") or "").strip()
            title = short_desc or msg[:180] or rule_id

            file_path = ""
            line_start: int | None = None
            line_end: int | None = None
            snippet = ""
            locations = res.get("locations") or []
            if locations and isinstance(locations[0], dict):
                phys = locations[0].get("physicalLocation") or {}
                file_path = normalize_path(
                    str((phys.get("artifactLocation") or {}).get("uri") or "")
                )
                region = phys.get("region") or {}
                line_start = region.get("startLine")
                line_end = region.get("endLine") or line_start
                snippet = str((region.get("snippet") or {}).get("text") or "")

            redacted_snippet = redact_secrets(snippet)
            redacted_msg = redact_secrets(msg)
            cve_id = _extract_regex(_CVE_RE, rule_id, title, msg, tags)
            cwe_id = _extract_regex(_CWE_RE, tags, rule_id, msg)
            category = _infer_category_from_tool(tool_name, rule_id, file_path)

            pkg_name = str(props.get("package_name") or props.get("pkg_name") or "")
            pkg_ver = str(props.get("package_version") or "")
            fixed_ver = str(props.get("fixed_version") or "")
            if cve_id and pkg_name and category == "sast":
                category = "sca"

            loc_token = f"line:{line_start}" if line_start is not None else title[:60]
            fp = compute_fingerprint(
                category=category,
                rule_id=rule_id,
                file_path=file_path,
                cve_id=cve_id,
                package_name=pkg_name,
                snippet_or_location=loc_token,
            )

            findings.append(
                NormalizedFinding(
                    title=redact_secrets(title)[:290],
                    description=redacted_msg,
                    tool_name=tool_name,
                    category=category,
                    rule_id=rule_id,
                    severity=severity,
                    fingerprint=fp,
                    file_path=file_path,
                    line_start=line_start,
                    line_end=line_end,
                    code_snippet=redacted_snippet,
                    cve_id=cve_id,
                    cwe_id=cwe_id,
                    cvss_score=cvss,
                    package_name=pkg_name,
                    package_version=pkg_ver,
                    fixed_version=fixed_ver,
                    package_status="vulnerable" if cve_id and pkg_name else "normal",
                    raw_finding={"ruleId": rule_id, "level": level, "message": redacted_msg},
                )
            )
    return findings


def _parse_trivy(data: dict[str, Any]) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    artifact_type = str(data.get("ArtifactType") or "").lower()
    results = data.get("Results") or []

    for block in results:
        if not isinstance(block, dict):
            continue
        target = normalize_path(str(block.get("Target") or ""))
        result_class = str(block.get("Class") or "").lower()

        for vuln in block.get("Vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            cve = str(vuln.get("VulnerabilityID") or "").upper()
            pkg = str(vuln.get("PkgName") or "")
            installed = str(vuln.get("InstalledVersion") or "")
            fixed = str(vuln.get("FixedVersion") or "")
            cvss_score: float | None = None
            cvss_obj = vuln.get("CVSS") or {}
            if isinstance(cvss_obj, dict):
                for source_data in cvss_obj.values():
                    if isinstance(source_data, dict) and source_data.get("V3Score") is not None:
                        cvss_score = _safe_float(source_data.get("V3Score"))
                        break

            severity = _normalize_severity(vuln.get("Severity"), cvss_score)
            cwes = vuln.get("CweIDs") or []
            cwe_id = str(cwes[0]).upper() if cwes else ""
            category = (
                "container"
                if artifact_type == "container_image" or result_class == "os-pkgs"
                else "sca"
            )
            title = str(vuln.get("Title") or f"{cve} in {pkg}")[:290]
            desc = redact_secrets(str(vuln.get("Description") or ""))
            fp = compute_fingerprint(
                category=category,
                rule_id=cve,
                file_path=target,
                cve_id=cve,
                package_name=pkg,
            )
            findings.append(
                NormalizedFinding(
                    title=title,
                    description=desc,
                    tool_name="trivy",
                    category=category,
                    rule_id=cve,
                    severity=severity,
                    fingerprint=fp,
                    file_path=target,
                    cve_id=cve if cve.startswith("CVE-") else "",
                    cwe_id=cwe_id,
                    cvss_score=cvss_score,
                    package_name=pkg,
                    package_version=installed,
                    fixed_version=fixed,
                    package_status="vulnerable",
                    raw_finding=vuln,
                )
            )

        for misc in block.get("Misconfigurations") or []:
            if not isinstance(misc, dict):
                continue
            rule_id = str(misc.get("ID") or misc.get("AVDID") or "trivy-misconfig")
            cause = misc.get("CauseMetadata") or {}
            start_line = cause.get("StartLine")
            end_line = cause.get("EndLine") or start_line
            severity = _normalize_severity(misc.get("Severity"))
            title = str(misc.get("Title") or rule_id)[:290]
            desc = redact_secrets(str(misc.get("Description") or misc.get("Message") or ""))
            fp = compute_fingerprint(
                category="iac",
                rule_id=rule_id,
                file_path=target,
                snippet_or_location=f"line:{start_line}" if start_line else title[:40],
            )
            findings.append(
                NormalizedFinding(
                    title=title,
                    description=desc,
                    tool_name="trivy",
                    category="iac",
                    rule_id=rule_id,
                    severity=severity,
                    fingerprint=fp,
                    file_path=target,
                    line_start=start_line,
                    line_end=end_line,
                    raw_finding=misc,
                )
            )

        for secret in block.get("Secrets") or []:
            if not isinstance(secret, dict):
                continue
            rule_id = str(secret.get("RuleID") or "trivy-secret")
            start_line = secret.get("StartLine")
            end_line = secret.get("EndLine") or start_line
            redacted_match = redact_secrets(str(secret.get("Match") or ""))
            fp = compute_fingerprint(
                category="secrets",
                rule_id=rule_id,
                file_path=target,
                snippet_or_location=f"line:{start_line}",
            )
            findings.append(
                NormalizedFinding(
                    title=str(secret.get("Title") or f"Exposed Secret ({rule_id})")[:290],
                    description="Potential hardcoded secret detected by Trivy.",
                    tool_name="trivy",
                    category="secrets",
                    rule_id=rule_id,
                    severity=_normalize_severity(secret.get("Severity") or "critical"),
                    fingerprint=fp,
                    file_path=target,
                    line_start=start_line,
                    line_end=end_line,
                    code_snippet=redacted_match,
                    raw_finding={
                        "RuleID": rule_id,
                        "StartLine": start_line,
                        "Match": redacted_match,
                    },
                )
            )
    return findings


def _parse_gitleaks(items: list[dict[str, Any]]) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    for item in items:
        rule_id = str(item.get("RuleID") or "gitleaks-secret")
        file_path = normalize_path(str(item.get("File") or ""))
        start_line = item.get("StartLine")
        end_line = item.get("EndLine") or start_line
        raw_secret = str(item.get("Secret") or "")
        raw_match = str(item.get("Match") or "")
        if raw_secret:
            raw_match = raw_match.replace(raw_secret, "[REDACTED]")
        redacted_match = redact_secrets(raw_match)

        fp = compute_fingerprint(
            category="secrets",
            rule_id=rule_id,
            file_path=file_path,
            snippet_or_location=f"line:{start_line}",
        )
        findings.append(
            NormalizedFinding(
                title=str(item.get("Description") or f"Leaked Secret ({rule_id})")[:290],
                description=(
                    f"Hardcoded secret detected in {file_path or 'repository'}. "
                    "Revoke and rotate this credential immediately."
                ),
                tool_name="gitleaks",
                category="secrets",
                rule_id=rule_id,
                severity="critical",
                fingerprint=fp,
                file_path=file_path,
                line_start=start_line,
                line_end=end_line,
                code_snippet=redacted_match,
                cwe_id="CWE-798",
                raw_finding={
                    "RuleID": rule_id,
                    "File": file_path,
                    "StartLine": start_line,
                    "Match": redacted_match,
                },
            )
        )
    return findings


def _parse_hadolint(items: list[dict[str, Any]]) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    for item in items:
        rule_id = str(item.get("code") or "DL0000")
        file_path = normalize_path(str(item.get("file") or "Dockerfile"))
        line = item.get("line")
        level = str(item.get("level") or "warning")
        severity = _normalize_severity(level)
        if rule_id in {"DL3002", "DL3004"} and severity == "medium":
            severity = "high"
        msg = str(item.get("message") or rule_id)
        fp = compute_fingerprint(
            category="container",
            rule_id=rule_id,
            file_path=file_path,
            snippet_or_location=f"line:{line}",
        )
        findings.append(
            NormalizedFinding(
                title=f"Dockerfile {rule_id}: {msg}"[:290],
                description=msg,
                tool_name="hadolint",
                category="container",
                rule_id=rule_id,
                severity=severity,
                fingerprint=fp,
                file_path=file_path,
                line_start=line,
                line_end=line,
                raw_finding=item,
            )
        )
    return findings


def _parse_zap(data: dict[str, Any]) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    risk_map = {"3": "high", "2": "medium", "1": "low", "0": "info"}
    for site in data.get("site") or []:
        if not isinstance(site, dict):
            continue
        site_name = str(site.get("@name") or "")
        for alert in site.get("alerts") or []:
            if not isinstance(alert, dict):
                continue
            rule_id = str(alert.get("pluginid") or alert.get("alertRef") or "zap-alert")
            title = str(alert.get("alert") or alert.get("name") or rule_id)[:290]
            riskcode = str(alert.get("riskcode") or "1")
            severity = risk_map.get(riskcode, "medium")
            cwe_num = str(alert.get("cweid") or "").strip()
            cwe_id = f"CWE-{cwe_num}" if cwe_num.isdigit() and cwe_num != "-1" else ""
            desc = _strip_html(str(alert.get("desc") or ""))
            solution = _strip_html(str(alert.get("solution") or ""))
            instances = alert.get("instances") or []
            uri = str(instances[0].get("uri") if instances else site_name)

            fp = compute_fingerprint(
                category="dast",
                rule_id=rule_id,
                file_path=uri,
                snippet_or_location=title[:60],
            )
            findings.append(
                NormalizedFinding(
                    title=title,
                    description=f"{desc}\n\nRemediation: {solution}".strip() if solution else desc,
                    tool_name="owasp-zap",
                    category="dast",
                    rule_id=rule_id,
                    severity=severity,
                    fingerprint=fp,
                    file_path=uri,
                    cwe_id=cwe_id,
                    reachability="reachable",
                    raw_finding={"pluginid": rule_id, "alert": title, "uri": uri},
                )
            )
    return findings


def _parse_nuclei(items: list[dict[str, Any]]) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    for item in items:
        rule_id = str(item.get("template-id") or "nuclei-template")
        info = item.get("info") or {}
        title = str(info.get("name") or rule_id)[:290]
        severity = _normalize_severity(info.get("severity"))
        matched_at = str(item.get("matched-at") or item.get("host") or "")
        classification = info.get("classification") or {}
        cwe_list = classification.get("cwe-id") or []
        cve_list = classification.get("cve-id") or []
        cwe_id = str(cwe_list[0]).upper() if isinstance(cwe_list, list) and cwe_list else ""
        cve_id = str(cve_list[0]).upper() if isinstance(cve_list, list) and cve_list else ""
        cvss = _safe_float(classification.get("cvss-score"))

        fp = compute_fingerprint(
            category="dast",
            rule_id=rule_id,
            file_path=matched_at,
            cve_id=cve_id,
            snippet_or_location=matched_at,
        )
        findings.append(
            NormalizedFinding(
                title=title,
                description=redact_secrets(str(info.get("description") or "")),
                tool_name="nuclei",
                category="dast",
                rule_id=rule_id,
                severity=severity,
                fingerprint=fp,
                file_path=matched_at,
                cve_id=cve_id,
                cwe_id=cwe_id,
                cvss_score=cvss,
                reachability="reachable",
                raw_finding=item,
            )
        )
    return findings


def _parse_osv(data: dict[str, Any]) -> list[NormalizedFinding]:
    findings: list[NormalizedFinding] = []
    for res in data.get("results") or []:
        if not isinstance(res, dict):
            continue
        source_path = normalize_path(str((res.get("source") or {}).get("path") or ""))
        for pkg_entry in res.get("packages") or []:
            if not isinstance(pkg_entry, dict):
                continue
            pkg_meta = pkg_entry.get("package") or {}
            pkg_name = str(pkg_meta.get("name") or "")
            pkg_ver = str(pkg_meta.get("version") or "")
            for vuln in pkg_entry.get("vulnerabilities") or []:
                if not isinstance(vuln, dict):
                    continue
                vuln_id = str(vuln.get("id") or "")
                aliases = [str(a).upper() for a in (vuln.get("aliases") or [])]
                cve_id = next((a for a in aliases if a.startswith("CVE-")), "")
                if not cve_id and vuln_id.upper().startswith("CVE-"):
                    cve_id = vuln_id.upper()

                cvss_score: float | None = None
                for sev_entry in vuln.get("severity") or []:
                    if isinstance(sev_entry, dict):
                        cvss_score = _safe_float(sev_entry.get("score"))
                        if cvss_score is not None:
                            break
                severity = _normalize_severity(None, cvss_score or 6.5)
                fp = compute_fingerprint(
                    category="sca",
                    rule_id=cve_id or vuln_id,
                    file_path=source_path,
                    cve_id=cve_id,
                    package_name=pkg_name,
                )
                findings.append(
                    NormalizedFinding(
                        title=str(vuln.get("summary") or f"{cve_id or vuln_id} in {pkg_name}")[
                            :290
                        ],
                        description=redact_secrets(str(vuln.get("details") or "")),
                        tool_name="osv-scanner",
                        category="sca",
                        rule_id=cve_id or vuln_id,
                        severity=severity,
                        fingerprint=fp,
                        file_path=source_path,
                        cve_id=cve_id,
                        cvss_score=cvss_score,
                        package_name=pkg_name,
                        package_version=pkg_ver,
                        package_status="vulnerable",
                        raw_finding=vuln,
                    )
                )
    return findings


def _parse_dependency_health(data: dict[str, Any]) -> list[NormalizedFinding]:
    """Parse pip-audit / outdated / orphan dependency inventory reports."""
    findings: list[NormalizedFinding] = []
    tool_name = str(data.get("tool") or "dependency-health").lower()
    for pkg in data.get("packages") or data.get("dependencies") or []:
        if not isinstance(pkg, dict):
            continue
        pkg_name = str(pkg.get("name") or "")
        pkg_ver = str(pkg.get("version") or "")
        latest = str(pkg.get("latest_version") or "")
        status = str(pkg.get("status") or "outdated").lower()
        file_path = normalize_path(str(pkg.get("file_path") or "requirements.txt"))

        # Handle pip-audit native format where "vulns" list is attached per dependency
        vulns = pkg.get("vulns")
        if isinstance(vulns, list) and vulns:
            for v in vulns:
                vid = str(v.get("id") or "")
                aliases = [str(a).upper() for a in (v.get("aliases") or [])]
                cve_id = next((a for a in aliases if a.startswith("CVE-")), "")
                if not cve_id and vid.upper().startswith("CVE-"):
                    cve_id = vid.upper()
                fixed_list = v.get("fix_versions") or []
                fixed = str(fixed_list[0]) if fixed_list else ""
                fp = compute_fingerprint(
                    category="sca",
                    rule_id=cve_id or vid,
                    file_path=file_path,
                    cve_id=cve_id,
                    package_name=pkg_name,
                )
                findings.append(
                    NormalizedFinding(
                        title=f"{cve_id or vid} in {pkg_name}=={pkg_ver}"[:290],
                        description=redact_secrets(str(v.get("description") or "")),
                        tool_name="pip-audit",
                        category="sca",
                        rule_id=cve_id or vid,
                        severity="high",
                        fingerprint=fp,
                        file_path=file_path,
                        cve_id=cve_id,
                        package_name=pkg_name,
                        package_version=pkg_ver,
                        fixed_version=fixed,
                        package_status="vulnerable",
                        raw_finding=v,
                    )
                )
            continue

        if status not in {"outdated", "orphan", "vulnerable"}:
            continue
        severity = "medium" if status == "outdated" else "low"
        rule_id = f"dependency.{status}"
        title = (
            f"Outdated package: {pkg_name} ({pkg_ver} -> {latest})"
            if status == "outdated" and latest
            else f"{status.capitalize()} package detected: {pkg_name} ({pkg_ver})"
        )
        fp = compute_fingerprint(
            category="sca",
            rule_id=rule_id,
            file_path=file_path,
            package_name=pkg_name,
        )
        findings.append(
            NormalizedFinding(
                title=title[:290],
                description=(
                    f"Package '{pkg_name}' version '{pkg_ver}' is marked as {status}."
                    + (f" Latest available: {latest}." if latest else "")
                ),
                tool_name=tool_name,
                category="sca",
                rule_id=rule_id,
                severity=severity,
                fingerprint=fp,
                file_path=file_path,
                package_name=pkg_name,
                package_version=pkg_ver,
                fixed_version=latest,
                package_status=status,
                raw_finding=pkg,
            )
        )
    return findings


def _parse_cyclonedx_sbom(data: dict[str, Any]) -> list[NormalizedFinding]:
    """Extract SBOM inventory items (optionally flagging vulnerabilities attached in CycloneDX)."""
    findings: list[NormalizedFinding] = []
    vulns = data.get("vulnerabilities") or []
    for vuln in vulns:
        if not isinstance(vuln, dict):
            continue
        vid = str(vuln.get("id") or "SBOM-VULN").upper()
        ratings = vuln.get("ratings") or []
        sev_raw = str(ratings[0].get("severity") if ratings else "medium")
        cvss = _safe_float(ratings[0].get("score") if ratings else None)
        affects = vuln.get("affects") or []
        pkg_ref = str(affects[0].get("ref") if affects else "sbom-component")
        fp = compute_fingerprint(
            category="sbom",
            rule_id=vid,
            file_path="sbom.cdx.json",
            cve_id=vid if vid.startswith("CVE-") else "",
            package_name=pkg_ref,
        )
        findings.append(
            NormalizedFinding(
                title=f"SBOM Vulnerability {vid} affecting {pkg_ref}"[:290],
                description=redact_secrets(str(vuln.get("description") or "")),
                tool_name="sbom-cyclonedx",
                category="sbom",
                rule_id=vid,
                severity=_normalize_severity(sev_raw, cvss),
                fingerprint=fp,
                file_path="sbom.cdx.json",
                cve_id=vid if vid.startswith("CVE-") else "",
                cvss_score=cvss,
                package_name=pkg_ref,
                package_status="vulnerable",
                raw_finding=vuln,
            )
        )
    return findings


def _load_json_or_jsonl(raw_payload: str) -> Any:
    text = raw_payload.strip()
    if not text:
        raise ParseError("Empty scanner payload.")
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        # Attempt JSONL (commonly produced by Nuclei)
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        parsed_lines: list[Any] = []
        try:
            for line in lines:
                parsed_lines.append(json.loads(line))
        except json.JSONDecodeError as exc:
            raise ParseError(f"Invalid JSON/JSONL payload: {exc}") from exc
        return parsed_lines


def detect_scanner_tool(
    raw_payload: str,
    *,
    format_hint: str = "auto",
    tool_hint: str = "",
) -> str:
    """Identify the scanner tool name even when a clean scan produces zero findings."""
    if tool_hint.strip():
        return tool_hint.strip().lower()
    fmt = format_hint.strip().lower()
    try:
        data = _load_json_or_jsonl(raw_payload)
    except ParseError:
        return fmt if fmt not in {"", "auto"} else "unknown"

    if isinstance(data, dict):
        if fmt == "sarif" or ("runs" in data and "version" in data):
            runs = data.get("runs") or []
            if isinstance(runs, list) and runs and isinstance(runs[0], dict):
                driver = (runs[0].get("tool") or {}).get("driver") or {}
                name = str(driver.get("name") or "").strip().lower()
                if name:
                    return name
            return "sarif"
        if fmt == "trivy" or ("Results" in data and "SchemaVersion" in data):
            return "trivy"
        if fmt == "zap" or "site" in data:
            return "owasp-zap"
        if fmt == "cyclonedx" or data.get("bomFormat") == "CycloneDX":
            return "sbom-cyclonedx"
        if fmt == "osv" or (
            "results" in data
            and isinstance(data["results"], list)
            and (not data["results"] or "packages" in data["results"][0])
        ):
            return "osv-scanner"
        if fmt in {"pip-audit", "dependency-health"} or (
            "packages" in data or "dependencies" in data
        ):
            return "pip-audit"
        if "template-id" in data:
            return "nuclei"
    elif isinstance(data, list):
        if data and isinstance(data[0], dict):
            first = data[0]
            if fmt == "gitleaks" or ("RuleID" in first and "File" in first):
                return "gitleaks"
            if fmt == "hadolint" or ("code" in first and "file" in first and "level" in first):
                return "hadolint"
            if fmt == "nuclei" or "template-id" in first:
                return "nuclei"
        if fmt not in {"", "auto"}:
            return fmt

    return fmt if fmt not in {"", "auto"} else "unknown"


def parse_scanner_report(
    raw_payload: str,
    *,
    format_hint: str = "auto",
    tool_hint: str = "",
) -> list[NormalizedFinding]:
    """Auto-detect and parse SARIF 2.1.0 or native JSON/JSONL security scanner reports."""
    data = _load_json_or_jsonl(raw_payload)
    fmt = format_hint.strip().lower()

    if isinstance(data, dict):
        if fmt == "sarif" or ("runs" in data and "version" in data):
            return _parse_sarif(data, tool_hint=tool_hint)
        if fmt == "trivy" or ("Results" in data and "SchemaVersion" in data):
            return _parse_trivy(data)
        if fmt == "zap" or "site" in data:
            return _parse_zap(data)
        if fmt == "osv" or (
            "results" in data
            and isinstance(data["results"], list)
            and (not data["results"] or "packages" in data["results"][0])
        ):
            return _parse_osv(data)
        if fmt == "cyclonedx" or data.get("bomFormat") == "CycloneDX":
            return _parse_cyclonedx_sbom(data)
        if fmt in {"pip-audit", "dependency-health"} or (
            "packages" in data or "dependencies" in data
        ):
            return _parse_dependency_health(data)
        if "template-id" in data:
            return _parse_nuclei([data])
        raise ParseError("Unrecognized JSON scanner report structure.")

    if isinstance(data, list):
        if not data:
            return []
        first = data[0]
        if not isinstance(first, dict):
            raise ParseError("Expected list of JSON objects in scanner report.")
        if fmt == "gitleaks" or ("RuleID" in first and "File" in first):
            return _parse_gitleaks(data)
        if fmt == "hadolint" or ("code" in first and "file" in first and "level" in first):
            return _parse_hadolint(data)
        if fmt == "nuclei" or "template-id" in first:
            return _parse_nuclei(data)
        raise ParseError("Unrecognized list-based scanner report structure.")

    raise ParseError("Scanner report must be a JSON object, array, or JSONL stream.")
