import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.ai.providers import (
    ExternalAIBlockedError,
    MockAIProvider,
    build_triage_prompt,
    get_ai_provider,
)
from app.ai.triage_service import enqueue_ai_triage_job, process_pending_ai_jobs, run_ai_triage
from app.core.config import Settings
from app.db.session import Base
from app.models.entities import Finding, Repository, Scan


@pytest.mark.unit
def test_build_triage_prompt_redacts_secrets_before_outbound_call():
    prompt = build_triage_prompt(
        title="Leaked credential",
        category="secrets",
        severity="critical",
        rule_id="aws-access-key",
        file_path=".env",
        description="Found AKIAIOSFODNN7EXAMPLE in .env",
        code_snippet="AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE",
        cve_id="",
        cwe_id="CWE-798",
    )
    assert "AKIAIOSFODNN7EXAMPLE" not in prompt
    assert "[REDACTED]" in prompt


@pytest.mark.unit
def test_zero_data_leak_blocks_gemini_when_external_disabled():
    settings = Settings(
        ai_provider="gemini",
        ai_allow_external=False,
        gemini_api_key="fake-key-for-test",
    )
    with pytest.raises(ExternalAIBlockedError):
        get_ai_provider(settings)


@pytest.mark.unit
def test_ai_triage_caches_by_hash_and_preserves_raw_finding():
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    session = sessionmaker(bind=engine)()
    try:
        repo = Repository(full_name="bytedump/payments")
        session.add(repo)
        session.flush()
        scan = Scan(repository_id=repo.id, tool_name="semgrep", category="sast")
        session.add(scan)
        session.flush()

        finding1 = Finding(
            repository_id=repo.id,
            first_scan_id=scan.id,
            last_scan_id=scan.id,
            fingerprint="fp-sqli-1",
            title="SQL Injection in query builder",
            description="Dynamic SQL built with user input",
            tool_name="semgrep",
            category="sast",
            rule_id="python.sqli",
            severity="critical",
            file_path="app/orders.py",
            code_snippet='db.execute("SELECT * FROM orders WHERE id=" + uid)',
            cwe_id="CWE-89",
            raw_finding_json='{"raw": true}',
        )
        finding2 = Finding(
            repository_id=repo.id,
            first_scan_id=scan.id,
            last_scan_id=scan.id,
            fingerprint="fp-sqli-2",
            title="SQL Injection in query builder",
            description="Dynamic SQL built with user input",
            tool_name="bandit",
            category="sast",
            rule_id="python.sqli",
            severity="critical",
            file_path="app/orders.py",
            code_snippet='db.execute("SELECT * FROM orders WHERE id=" + uid)',
            cwe_id="CWE-89",
            raw_finding_json='{"raw": true}',
        )
        session.add_all([finding1, finding2])
        session.commit()

        settings = Settings(ai_provider="mock", ai_allow_external=False)
        t1 = run_ai_triage(session, finding1, settings)
        assert t1 is not None
        assert t1.verdict in {
            "true_positive",
            "likely_true_positive",
            "needs_review",
            "likely_false_positive",
        }
        assert 0.0 <= t1.confidence <= 1.0
        assert finding1.raw_finding_json == '{"raw": true}'  # Raw evidence untouched!

        # Second finding with identical content hash reuses cache
        t2 = run_ai_triage(session, finding2, settings)
        assert t2 is not None
        assert t2.content_hash == t1.content_hash
        assert t2.provider == "cache"

        # Job queue round-trip
        job = enqueue_ai_triage_job(session, finding1.id)
        processed = process_pending_ai_jobs(session, settings)
        assert processed == 1
        session.refresh(job)
        assert job.status == "completed"
    finally:
        session.close()
        engine.dispose()


@pytest.mark.unit
def test_mock_provider_flags_test_fixture_as_likely_false_positive():
    provider = MockAIProvider()
    res = provider.triage(
        title="Hardcoded password",
        category="secrets",
        severity="high",
        rule_id="generic-secret",
        file_path="tests/fixtures/sample_auth.py",
        description="Dummy credential in unit test",
        code_snippet='PASSWORD = "[REDACTED]"',
        cve_id="",
        cwe_id="CWE-798",
    )
    assert res.verdict == "likely_false_positive"
