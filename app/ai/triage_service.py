import hashlib
import json
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.ai.providers import AIProviderError, ExternalAIBlockedError, get_ai_provider
from app.core.config import Settings
from app.core.redaction import redact_secrets
from app.models.entities import AITriage, Finding, Job


def compute_triage_content_hash(finding: Finding) -> str:
    """Deterministic content hash used to reuse AI triage results across identical findings."""
    payload = "|".join(
        [
            finding.category,
            finding.rule_id,
            finding.severity,
            finding.file_path,
            finding.cve_id,
            finding.cwe_id,
            redact_secrets(finding.code_snippet),
            redact_secrets(finding.title),
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def run_ai_triage(
    db: Session,
    finding: Finding,
    settings: Settings,
    *,
    force_refresh: bool = False,
) -> AITriage | None:
    """Run (or fetch cached) AI pre-triage for a finding without altering its raw scanner data."""
    content_hash = compute_triage_content_hash(finding)

    if not force_refresh:
        cached = db.scalar(
            select(AITriage)
            .where(AITriage.content_hash == content_hash)
            .order_by(AITriage.created_at.desc())
        )
        if cached is not None:
            if cached.finding_id == finding.id:
                return cached
            cloned = AITriage(
                finding_id=finding.id,
                content_hash=content_hash,
                provider="cache",
                model_name=cached.model_name,
                verdict=cached.verdict,
                confidence=cached.confidence,
                reasoning=cached.reasoning,
                suggested_fix=cached.suggested_fix,
                duplicate_group_hint=cached.duplicate_group_hint,
            )
            db.add(cloned)
            db.commit()
            db.refresh(cloned)
            return cloned

    provider = get_ai_provider(settings)
    if provider is None:
        return None

    output = provider.triage(
        title=finding.title,
        category=finding.category,
        severity=finding.severity,
        rule_id=finding.rule_id,
        file_path=finding.file_path,
        description=finding.description,
        code_snippet=finding.code_snippet,
        cve_id=finding.cve_id,
        cwe_id=finding.cwe_id,
    )
    record = AITriage(
        finding_id=finding.id,
        content_hash=content_hash,
        provider=provider.provider_name,
        model_name=provider.model_name,
        verdict=output.verdict,
        confidence=output.confidence,
        reasoning=output.reasoning,
        suggested_fix=output.suggested_fix,
        duplicate_group_hint=output.duplicate_group_hint,
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record


def enqueue_ai_triage_job(db: Session, finding_id: int) -> Job:
    """Persist an asynchronous AI triage job in PostgreSQL for crash-resilient execution."""
    job = Job(
        job_type="ai_triage",
        payload_json=json.dumps({"finding_id": finding_id}),
        status="pending",
    )
    db.add(job)
    db.commit()
    db.refresh(job)
    return job


def process_pending_ai_jobs(db: Session, settings: Settings, *, limit: int = 20) -> int:
    """Process pending AI triage jobs safely with retry and graceful failure recording."""
    jobs = list(
        db.scalars(
            select(Job)
            .where(Job.job_type == "ai_triage", Job.status == "pending")
            .order_by(Job.created_at.asc())
            .limit(limit)
        )
    )
    completed = 0
    for job in jobs:
        job.status = "running"
        job.attempts += 1
        job.started_at = datetime.now(UTC)
        db.commit()
        try:
            payload = json.loads(job.payload_json)
            finding_id = int(payload["finding_id"])
            finding = db.get(Finding, finding_id)
            if finding is None:
                job.status = "failed"
                job.last_error = f"Finding {finding_id} not found"
            else:
                run_ai_triage(db, finding, settings)
                job.status = "completed"
                completed += 1
        except (AIProviderError, ExternalAIBlockedError, KeyError, ValueError) as exc:
            job.last_error = str(exc)
            job.status = "failed" if job.attempts >= job.max_attempts else "pending"
        finally:
            job.finished_at = datetime.now(UTC)
            db.commit()
    return completed
