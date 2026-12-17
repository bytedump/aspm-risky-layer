import pytest

from app.domain.quality_gate import (
    DEFAULT_GATE_RULES,
    GateFindingInput,
    GateRule,
    evaluate_quality_gate,
)
from app.domain.scoring import RiskContext, calculate_risk_score


@pytest.mark.unit
def test_risk_score_prioritizes_kev_internet_facing_over_internal_unreachable():
    high_risk = calculate_risk_score(
        RiskContext(
            severity="high",
            category="sca",
            cvss_score=8.1,
            epss_score=0.85,
            is_kev=True,
            exposure="internet_facing",
            criticality="critical",
            reachability="reachable",
        )
    )
    low_risk = calculate_risk_score(
        RiskContext(
            severity="high",
            category="sca",
            cvss_score=7.5,
            epss_score=0.01,
            is_kev=False,
            exposure="internal",
            criticality="low",
            reachability="unreachable",
        )
    )
    assert high_risk.score == 100.0
    assert low_risk.score < 60.0
    assert high_risk.score > low_risk.score
    assert "kev" in high_risk.breakdown


@pytest.mark.unit
def test_quality_gate_blocks_leaked_env_secret_immediately():
    findings = [
        GateFindingInput(
            fingerprint="fp-env",
            title="Leaked API key in .env",
            category="secrets",
            severity="critical",
            file_path=".env",
            is_new=True,
        )
    ]
    decision = evaluate_quality_gate(findings, DEFAULT_GATE_RULES, baseline_mode=True)
    assert decision.status == "fail"
    assert len(decision.blockers) == 1
    assert decision.blockers[0].rule_name == "Block leaked secrets and .env credentials"


@pytest.mark.unit
def test_quality_gate_respects_baseline_mode_for_legacy_findings():
    legacy_critical = GateFindingInput(
        fingerprint="fp-legacy",
        title="Old SQLi in legacy module",
        category="sast",
        severity="critical",
        file_path="legacy/old.py",
        is_new=False,
    )
    decision = evaluate_quality_gate([legacy_critical], DEFAULT_GATE_RULES, baseline_mode=True)
    assert decision.status == "pass"
    assert decision.baseline_ignored_count == 1


@pytest.mark.unit
def test_quality_gate_firewall_rule_order_first_match_wins():
    rules = [
        GateRule(
            priority=1,
            name="Ignore test fixtures",
            action="ignore",
            category="any",
            min_severity="info",
            new_only=False,
            file_pattern="tests/*",
        ),
        GateRule(
            priority=10,
            name="Block all criticals",
            action="block",
            category="any",
            min_severity="critical",
            new_only=False,
        ),
    ]
    findings = [
        GateFindingInput(
            fingerprint="fp-test-file",
            title="Dummy secret in test fixture",
            category="secrets",
            severity="critical",
            file_path="tests/fixtures/fake.env",
            is_new=True,
        )
    ]
    decision = evaluate_quality_gate(findings, rules, baseline_mode=False)
    assert decision.status == "pass"
    assert len(decision.blockers) == 0


@pytest.mark.unit
def test_quality_gate_warns_without_blocking_and_honors_approved_exceptions():
    findings = [
        GateFindingInput(
            fingerprint="fp-high-new",
            title="Missing HSTS header",
            category="dast",
            severity="high",
            file_path="https://app.local/",
            is_new=True,
        ),
        GateFindingInput(
            fingerprint="fp-crit-accepted",
            title="Accepted risk CVE",
            category="sca",
            severity="critical",
            file_path="requirements.txt",
            is_new=True,
            status="risk_accepted",
            has_active_exception=True,
        ),
    ]
    decision = evaluate_quality_gate(findings, DEFAULT_GATE_RULES, baseline_mode=True)
    assert decision.status == "warn"
    assert len(decision.warnings) == 1
    assert len(decision.blockers) == 0
    assert decision.exempted_count == 1
