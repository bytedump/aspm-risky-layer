from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine, inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from app.db.session import Base
from app.models.entities import (
    AITriage,
    ApiToken,
    AuditLog,
    Finding,
    FindingEvent,
    FindingException,
    GitEvent,
    Job,
    Policy,
    PolicyRule,
    Repository,
    RetentionSetting,
    Scan,
    User,
    UserRepositoryAccess,
)


@pytest.fixture()
def db_session():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    session_local = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    session = session_local()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


@pytest.mark.unit
def test_all_expected_tables_created(db_session):
    inspector = inspect(db_session.bind)
    tables = set(inspector.get_table_names())
    expected = {
        "users",
        "repositories",
        "user_repository_access",
        "api_tokens",
        "git_events",
        "policies",
        "policy_rules",
        "scans",
        "findings",
        "finding_events",
        "finding_exceptions",
        "ai_triages",
        "jobs",
        "audit_logs",
        "retention_settings",
    }
    assert expected.issubset(tables)


@pytest.mark.unit
def test_finding_fingerprint_unique_per_repository(db_session):
    repo = Repository(full_name="bytedump/demo-app", criticality="high", exposure="internet_facing")
    db_session.add(repo)
    db_session.flush()

    scan = Scan(
        repository_id=repo.id,
        tool_name="semgrep",
        category="sast",
        commit_sha="abc1234",
        branch="main",
    )
    db_session.add(scan)
    db_session.flush()

    f1 = Finding(
        repository_id=repo.id,
        first_scan_id=scan.id,
        last_scan_id=scan.id,
        fingerprint="fp-unique-001",
        title="SQL Injection",
        tool_name="semgrep",
        category="sast",
        rule_id="python.sqlalchemy.sqli",
        severity="critical",
        raw_finding_json="{}",
    )
    db_session.add(f1)
    db_session.commit()

    duplicate = Finding(
        repository_id=repo.id,
        first_scan_id=scan.id,
        last_scan_id=scan.id,
        fingerprint="fp-unique-001",
        title="SQL Injection duplicate",
        tool_name="semgrep",
        category="sast",
        rule_id="python.sqlalchemy.sqli",
        severity="critical",
        raw_finding_json="{}",
    )
    db_session.add(duplicate)
    with pytest.raises(IntegrityError):
        db_session.commit()


@pytest.mark.unit
def test_policy_rules_and_exception_relationships(db_session):
    admin = User(
        username="admin",
        email="admin@corp.local",
        full_name="Admin User",
        password_hash="hash-placeholder",
        role="admin",
    )
    dev = User(
        username="dev1",
        email="dev1@corp.local",
        full_name="Dev One",
        password_hash="hash-placeholder",
        role="developer",
    )
    policy = Policy(name="Strict Intranet", is_default=True, baseline_mode=True)
    db_session.add_all([admin, dev, policy])
    db_session.flush()

    rule = PolicyRule(
        policy_id=policy.id,
        priority=1,
        name="Block leaked secrets",
        action="block",
        category="secrets",
        min_severity="info",
        new_only=False,
    )
    repo = Repository(full_name="bytedump/payments", policy_id=policy.id)
    db_session.add_all([rule, repo])
    db_session.flush()

    db_session.add(UserRepositoryAccess(user_id=dev.id, repository_id=repo.id))
    db_session.add(
        ApiToken(
            repository_id=repo.id,
            name="ci-token",
            token_prefix="rl_12345",
            token_hash="sha256-token-hash",
            created_by_id=admin.id,
        )
    )
    db_session.add(
        GitEvent(
            repository_id=repo.id,
            event_type="pull_request",
            action="opened",
            actor="dev1",
            branch="feat/checkout",
            base_branch="main",
            pr_number=42,
            status="pending",
        )
    )
    scan = Scan(repository_id=repo.id, tool_name="gitleaks", category="secrets", branch="feat/checkout")
    db_session.add(scan)
    db_session.flush()

    finding = Finding(
        repository_id=repo.id,
        first_scan_id=scan.id,
        last_scan_id=scan.id,
        fingerprint="fp-secret-1",
        title="AWS Secret Key",
        tool_name="gitleaks",
        category="secrets",
        rule_id="aws-access-token",
        severity="critical",
        raw_finding_json="{}",
    )
    db_session.add(finding)
    db_session.flush()

    exc = FindingException(
        finding_id=finding.id,
        requested_by_id=dev.id,
        approved_by_id=admin.id,
        status="approved",
        justification="Test fixture key revoked",
        expires_at=datetime.now(UTC) + timedelta(days=30),
    )
    evt = FindingEvent(
        finding_id=finding.id,
        actor_id=admin.id,
        event_type="exception_approved",
        old_status="new",
        new_status="risk_accepted",
    )
    ai = AITriage(
        finding_id=finding.id,
        content_hash="abc-hash",
        provider="mock",
        model_name="mock-v1",
        verdict="true_positive",
        confidence=0.92,
        reasoning="Matches AWS key format.",
        suggested_fix="Revoke and rotate key.",
    )
    job = Job(job_type="ai_triage", payload_json='{"finding_id": 1}')
    audit = AuditLog(actor_id=admin.id, actor_username="admin", action="policy.create")
    retention = RetentionSetting(raw_payload_retention_days=90, auto_purge_enabled=True)
    db_session.add_all([exc, evt, ai, job, audit, retention])
    db_session.commit()

    assert len(policy.rules) == 1
    assert repo.policy.name == "Strict Intranet"
    assert finding.exceptions[0].approved_by_id == admin.id
    assert finding.ai_triages[0].verdict == "true_positive"
