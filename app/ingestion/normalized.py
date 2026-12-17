from dataclasses import dataclass, field


@dataclass(slots=True)
class NormalizedFinding:
    """Canonical representation of a finding emitted by any supported security scanner."""

    title: str
    description: str
    tool_name: str
    category: str  # sast | sca | secrets | container | iac | dast | sbom
    rule_id: str
    severity: str  # critical | high | medium | low | info
    fingerprint: str
    file_path: str = ""
    line_start: int | None = None
    line_end: int | None = None
    code_snippet: str = ""
    cve_id: str = ""
    cwe_id: str = ""
    cvss_score: float | None = None
    epss_score: float | None = None
    is_kev: bool = False
    reachability: str = "unknown"
    package_name: str = ""
    package_version: str = ""
    fixed_version: str = ""
    package_status: str = "normal"  # normal | outdated | orphan | vulnerable
    raw_finding: dict[str, object] = field(default_factory=dict)
