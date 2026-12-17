from dataclasses import dataclass, field
from fnmatch import fnmatch

SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


@dataclass(frozen=True, slots=True)
class GateRule:
    """Firewall/SIEM-style ordered Quality Gate rule (lower priority evaluated first)."""

    priority: int
    name: str
    action: str  # block | warn | ignore
    category: str = "any"
    min_severity: str = "high"
    require_kev: bool = False
    min_epss: float | None = None
    new_only: bool = True
    file_pattern: str | None = None
    enabled: bool = True


@dataclass(frozen=True, slots=True)
class GateFindingInput:
    fingerprint: str
    title: str
    category: str
    severity: str
    file_path: str = ""
    is_kev: bool = False
    epss_score: float | None = None
    is_new: bool = True
    status: str = "new"
    has_active_exception: bool = False


@dataclass(frozen=True, slots=True)
class GateViolation:
    fingerprint: str
    title: str
    severity: str
    category: str
    rule_name: str
    action: str


@dataclass(slots=True)
class GateDecision:
    status: str  # pass | warn | fail
    blockers: list[GateViolation] = field(default_factory=list)
    warnings: list[GateViolation] = field(default_factory=list)
    exempted_count: int = 0
    baseline_ignored_count: int = 0
    evaluated_count: int = 0

    def to_summary_dict(self) -> dict[str, object]:
        return {
            "status": self.status,
            "blockers_count": len(self.blockers),
            "warnings_count": len(self.warnings),
            "exempted_count": self.exempted_count,
            "baseline_ignored_count": self.baseline_ignored_count,
            "evaluated_count": self.evaluated_count,
            "blockers": [
                {
                    "fingerprint": b.fingerprint,
                    "title": b.title,
                    "severity": b.severity,
                    "category": b.category,
                    "rule_name": b.rule_name,
                }
                for b in self.blockers
            ],
            "warnings": [
                {
                    "fingerprint": w.fingerprint,
                    "title": w.title,
                    "severity": w.severity,
                    "category": w.category,
                    "rule_name": w.rule_name,
                }
                for w in self.warnings
            ],
        }


DEFAULT_GATE_RULES: list[GateRule] = [
    GateRule(
        priority=10,
        name="Block leaked secrets and .env credentials",
        action="block",
        category="secrets",
        min_severity="info",
        new_only=False,
    ),
    GateRule(
        priority=15,
        name="Block .env file findings immediately",
        action="block",
        category="any",
        min_severity="low",
        new_only=False,
        file_pattern="*.env*",
    ),
    GateRule(
        priority=20,
        name="Block actively exploited CISA KEV vulnerabilities",
        action="block",
        category="any",
        min_severity="medium",
        require_kev=True,
        new_only=True,
    ),
    GateRule(
        priority=30,
        name="Block new critical findings",
        action="block",
        category="any",
        min_severity="critical",
        new_only=True,
    ),
    GateRule(
        priority=40,
        name="Warn on new high findings",
        action="warn",
        category="any",
        min_severity="high",
        new_only=True,
    ),
]


def _rule_matches(rule: GateRule, finding: GateFindingInput, *, baseline_mode: bool) -> bool:
    if not rule.enabled:
        return False

    if rule.category != "any" and rule.category.lower() != finding.category.lower():
        return False

    finding_rank = SEVERITY_RANK.get(finding.severity.lower(), 0)
    rule_rank = SEVERITY_RANK.get(rule.min_severity.lower(), 0)
    if finding_rank < rule_rank:
        return False

    if rule.require_kev and not finding.is_kev:
        return False

    if rule.min_epss is not None and (
        finding.epss_score is None or finding.epss_score < rule.min_epss
    ):
        return False

    if rule.file_pattern:
        path = finding.file_path.replace("\\", "/")
        basename = path.split("/")[-1]
        if not (fnmatch(path, rule.file_pattern) or fnmatch(basename, rule.file_pattern)):
            return False

    if baseline_mode and rule.new_only and not finding.is_new:
        return False

    return True


def evaluate_quality_gate(
    findings: list[GateFindingInput],
    rules: list[GateRule],
    *,
    baseline_mode: bool = True,
) -> GateDecision:
    """Evaluate findings deterministically using ordered firewall-style rules (first match wins)."""
    ordered_rules = sorted((r for r in rules if r.enabled), key=lambda r: r.priority)
    decision = GateDecision(status="pass", evaluated_count=len(findings))

    for finding in findings:
        if finding.status in {"fixed", "false_positive"} or finding.has_active_exception:
            decision.exempted_count += 1
            continue

        matched_rule: GateRule | None = None
        skipped_by_baseline = False

        for rule in ordered_rules:
            if _rule_matches(rule, finding, baseline_mode=baseline_mode):
                matched_rule = rule
                break
            if (
                baseline_mode
                and rule.new_only
                and not finding.is_new
                and _rule_matches(rule, finding, baseline_mode=False)
            ):
                skipped_by_baseline = True

        if matched_rule is None:
            if skipped_by_baseline:
                decision.baseline_ignored_count += 1
            continue

        action = matched_rule.action.lower()
        if action == "ignore":
            decision.exempted_count += 1
        elif action == "warn":
            decision.warnings.append(
                GateViolation(
                    fingerprint=finding.fingerprint,
                    title=finding.title,
                    severity=finding.severity,
                    category=finding.category,
                    rule_name=matched_rule.name,
                    action="warn",
                )
            )
        elif action == "block":
            decision.blockers.append(
                GateViolation(
                    fingerprint=finding.fingerprint,
                    title=finding.title,
                    severity=finding.severity,
                    category=finding.category,
                    rule_name=matched_rule.name,
                    action="block",
                )
            )

    if decision.blockers:
        decision.status = "fail"
    elif decision.warnings:
        decision.status = "warn"
    else:
        decision.status = "pass"
    return decision
