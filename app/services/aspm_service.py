import json
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.ai.triage_service import enqueue_ai_triage_job, process_pending_ai_jobs
from app.core.config import Settings
from app.domain.quality_gate import (
    DEFAULT_GATE_RULES,
    GateDecision,
    GateFindingInput,
    GateRule,
    evaluate_quality_gate,
)
from app.domain.scoring import RiskContext, calculate_risk_score
from app.ingestion.parsers import detect_scanner_tool, parse_scanner_report
from app.models.entities import (
    AuditLog,
    Finding,
    FindingEvent,
    FindingException,
    GitEvent,
    Policy,
    PolicyRule,
    Repository,
    Scan,
    User,
)
from app.services.storage_service import get_or_create_retention_setting, purge_expired_raw_payloads


def record_audit(
    db: Session,
    *,
    action: str,
    actor: User | None = None,
    actor_username: str = "system",
    target_type: str = "",
    target_id: str = "",
    ip_address: str = "",
    details: dict[str, Any] | None = None,
) -> AuditLog:
    entry = AuditLog(
        actor_id=actor.id if actor else None,
        actor_username=actor.username if actor else actor_username,
        action=action,
        target_type=target_type,
        target_id=str(target_id),
        ip_address=ip_address,
        details_json=json.dumps(details or {}),
    )
    db.add(entry)
    db.commit()
    return entry


def ensure_default_policy(db: Session) -> Policy:
    policy = db.scalar(select(Policy).where(Policy.is_default.is_(True)))
    if policy is not None:
        return policy
    policy = db.scalar(select(Policy).order_by(Policy.id.asc()))
    if policy is not None:
        policy.is_default = True
        db.commit()
        return policy

    policy = Policy(
        name="Default Intranet Firewall Gate",
        description=(
            "Deterministic baseline policy: blocks leaked secrets/.env, CISA KEV, "
            "and new Critical findings; warns on new High findings."
        ),
        is_default=True,
        baseline_mode=True,
    )
    db.add(policy)
    db.flush()
    for default_rule in DEFAULT_GATE_RULES:
        db.add(
            PolicyRule(
                policy_id=policy.id,
                priority=default_rule.priority,
                name=default_rule.name,
                enabled=default_rule.enabled,
                action=default_rule.action,
                category=default_rule.category,
                min_severity=default_rule.min_severity,
                require_kev=default_rule.require_kev,
                min_epss=default_rule.min_epss,
                new_only=default_rule.new_only,
                file_pattern=default_rule.file_pattern,
            )
        )
    db.commit()
    db.refresh(policy)
    return policy


def _has_active_exception(finding: Finding, now: datetime) -> bool:
    for exc in finding.exceptions:
        if exc.status != "approved":
            continue
        expires = exc.expires_at
        if expires.tzinfo is None:
            expires = expires.replace(tzinfo=UTC)
        if expires > now:
            return True
    return False


def build_pr_comment_markdown(
    *,
    repo_name: str,
    tool_name: str,
    decision: GateDecision,
    findings_total: int,
    findings_new: int,
    expose_details: bool = False,
) -> str:
    """Build PR comment markdown (strictly redacted by default to avoid GitHub leaks)."""
    if decision.status == "fail":
        badge = "BLOCKED"
    elif decision.status == "warn":
        badge = "WARN"
    else:
        badge = "PASSED"

    if not expose_details:
        return "\n".join(
            [
                f"## ASPM Risky Layer — Quality Gate: **{badge}**",
                "",
                f"- **Status:** `{badge}`",
                "- Security findings and technical details are intentionally withheld from GitHub. "
                "Sign in to the private ASPM Risky Layer dashboard to view findings "
                "and remediation guidance.",
                "",
                "_Deterministic Quality Gate evaluated by ASPM Risky Layer._",
            ]
        )

    lines = [
        f"## ASPM Risky Layer — Quality Gate: **{badge}**",
        "",
        f"- **Repository:** `{repo_name}` | **Scanner:** `{tool_name}`",
        f"- **Findings in scan:** {findings_total} total ({findings_new} new)",
        f"- **Blockers:** {len(decision.blockers)} | **Warnings:** {len(decision.warnings)} "
        f"| **Exempted/Baseline:** {decision.exempted_count + decision.baseline_ignored_count}",
    ]
    if decision.blockers:
        lines.append("")
        lines.append("### Blocking Findings")
        for b in decision.blockers[:10]:
            lines.append(
                f"- `[{b.severity.upper()}]` **{b.title}** ({b.category}) — Rule: *{b.rule_name}*"
            )
    if decision.warnings:
        lines.append("")
        lines.append("### Warnings")
        for w in decision.warnings[:10]:
            lines.append(
                f"- `[{w.severity.upper()}]` {w.title} ({w.category}) — Rule: *{w.rule_name}*"
            )
    lines.append("")
    lines.append(
        "_Deterministic Quality Gate evaluated by ASPM Risky Layer. "
        "AI triage runs asynchronously and never overrides gate policies._"
    )
    return "\n".join(lines)


def ingest_scan_report(
    db: Session,
    *,
    repo: Repository,
    raw_payload: str,
    commit_sha: str,
    branch: str,
    pr_number: int | None,
    actor: str,
    workflow_run_id: str,
    format_hint: str,
    tool_hint: str,
    run_ai_triage_now: bool,
    settings: Settings,
) -> tuple[Scan, GateDecision, str, int]:
    """Ingest, deduplicate, auto-resolve fixed findings, score, and evaluate Quality Gate."""
    payload_bytes = len(raw_payload.encode("utf-8"))
    if payload_bytes > settings.max_ingest_payload_bytes:
        raise ValueError(
            f"Payload size ({payload_bytes} bytes) exceeds limit "
            f"({settings.max_ingest_payload_bytes} bytes)."
        )

    normalized = parse_scanner_report(
        raw_payload, format_hint=format_hint, tool_hint=tool_hint
    )
    detected = detect_scanner_tool(
        raw_payload, format_hint=format_hint, tool_hint=tool_hint
    )
    inferred_tool = (
        detected
        if detected != "unknown"
        else (normalized[0].tool_name.lower() if normalized else "unknown")
    )
    inferred_category = normalized[0].category if normalized else "sast"

    now = datetime.now(UTC)
    scan = Scan(
        repository_id=repo.id,
        tool_name=inferred_tool,
        category=inferred_category,
        commit_sha=commit_sha,
        branch=branch or repo.default_branch,
        pr_number=pr_number,
        actor=actor or "ci-runner",
        workflow_run_id=workflow_run_id,
        status="completed",
        raw_payload=raw_payload,
        raw_payload_bytes=payload_bytes,
        started_at=now,
        completed_at=now,
    )
    db.add(scan)
    db.flush()

    gate_inputs: list[GateFindingInput] = []
    new_finding_ids: list[int] = []
    seen_fps_in_scan: set[str] = set()
    new_count = 0

    for item in normalized:
        # Deduplicate inside the same scan payload too
        if item.fingerprint in seen_fps_in_scan:
            continue
        seen_fps_in_scan.add(item.fingerprint)

        risk = calculate_risk_score(
            RiskContext(
                severity=item.severity,
                category=item.category,
                cvss_score=item.cvss_score,
                epss_score=item.epss_score,
                is_kev=item.is_kev,
                exposure=repo.exposure,
                criticality=repo.criticality,
                reachability=item.reachability,
            )
        )

        existing = db.scalar(
            select(Finding).where(
                Finding.repository_id == repo.id,
                Finding.fingerprint == item.fingerprint,
            )
        )
        if existing is not None:
            existing.last_scan_id = scan.id
            existing.last_seen_at = now
            existing.occurrence_count += 1
            existing.risk_score = risk.score
            if existing.status == "fixed":
                existing.status = "new"
                db.add(
                    FindingEvent(
                        finding_id=existing.id,
                        event_type="reopened",
                        old_status="fixed",
                        new_status="new",
                        comment=f"Re-detected in scan #{scan.id} ({inferred_tool}).",
                    )
                )
            is_new = False
            finding_obj = existing
        else:
            finding_obj = Finding(
                repository_id=repo.id,
                first_scan_id=scan.id,
                last_scan_id=scan.id,
                fingerprint=item.fingerprint,
                title=item.title,
                description=item.description,
                tool_name=item.tool_name,
                category=item.category,
                rule_id=item.rule_id,
                severity=item.severity,
                file_path=item.file_path,
                line_start=item.line_start,
                line_end=item.line_end,
                code_snippet=item.code_snippet,
                cve_id=item.cve_id,
                cwe_id=item.cwe_id,
                cvss_score=item.cvss_score,
                epss_score=item.epss_score,
                is_kev=item.is_kev,
                reachability=item.reachability,
                package_name=item.package_name,
                package_version=item.package_version,
                fixed_version=item.fixed_version,
                package_status=item.package_status,
                risk_score=risk.score,
                status="new",
                occurrence_count=1,
                is_baseline=False,
                raw_finding_json=json.dumps(item.raw_finding),
                first_seen_at=now,
                last_seen_at=now,
            )
            db.add(finding_obj)
            db.flush()
            new_count += 1
            is_new = True
            new_finding_ids.append(finding_obj.id)

        gate_inputs.append(
            GateFindingInput(
                fingerprint=finding_obj.fingerprint,
                title=finding_obj.title,
                category=finding_obj.category,
                severity=finding_obj.severity,
                file_path=finding_obj.file_path,
                is_kev=finding_obj.is_kev,
                epss_score=finding_obj.epss_score,
                is_new=is_new,
                status=finding_obj.status,
                has_active_exception=_has_active_exception(finding_obj, now),
            )
        )

    policy = repo.policy or ensure_default_policy(db)
    gate_rules = [
        GateRule(
            priority=r.priority,
            name=r.name,
            action=r.action,
            category=r.category,
            min_severity=r.min_severity,
            require_kev=r.require_kev,
            min_epss=r.min_epss,
            new_only=r.new_only,
            file_pattern=r.file_pattern,
            enabled=r.enabled,
        )
        for r in policy.rules
    ]
    decision = evaluate_quality_gate(
        gate_inputs, gate_rules, baseline_mode=policy.baseline_mode
    )

    # Non-destructive auto-resolution on the default branch:
    # Findings from the same scanner no longer present in the new clean scan transition to `fixed`
    # while keeping 100% of historical scan logs, raw payloads, and immutable FindingEvents.
    auto_resolved_count = 0
    if scan.branch == repo.default_branch and inferred_tool != "unknown":
        open_for_tool = list(
            db.scalars(
                select(Finding).where(
                    Finding.repository_id == repo.id,
                    func.lower(Finding.tool_name) == inferred_tool.lower(),
                    Finding.status.in_(("new", "triaging", "confirmed")),
                )
            )
        )
        for stale in open_for_tool:
            if stale.fingerprint in seen_fps_in_scan:
                continue
            old_status = stale.status
            stale.status = "fixed"
            db.add(
                FindingEvent(
                    finding_id=stale.id,
                    event_type="auto_resolved",
                    old_status=old_status,
                    new_status="fixed",
                    comment=(
                        f"No longer detected in scan #{scan.id} ({inferred_tool}) "
                        f"on branch '{scan.branch}'."
                    ),
                )
            )
            auto_resolved_count += 1

    scan.findings_total = len(gate_inputs)
    scan.findings_new = new_count
    scan.gate_status = decision.status
    scan.gate_summary_json = json.dumps(
        {**decision.to_summary_dict(), "auto_resolved_count": auto_resolved_count}
    )
    db.commit()
    db.refresh(scan)

    if auto_resolved_count > 0:
        record_audit(
            db,
            action="findings.auto_resolved",
            actor_username=scan.actor,
            target_type="repository",
            target_id=str(repo.id),
            details={
                "scan_id": scan.id,
                "tool": inferred_tool,
                "branch": scan.branch,
                "resolved_count": auto_resolved_count,
            },
        )

    # Enqueue AI triage jobs for new findings (never blocks or alters Quality Gate)
    if settings.ai_provider != "none":
        for fid in new_finding_ids:
            enqueue_ai_triage_job(db, fid)
        if run_ai_triage_now and new_finding_ids:
            process_pending_ai_jobs(db, settings, limit=len(new_finding_ids))

    # Optional auto-purge check per admin retention setting
    retention_cfg = get_or_create_retention_setting(db, settings)
    if retention_cfg.auto_purge_enabled:
        purge_expired_raw_payloads(db, settings=settings)

    comment_md = build_pr_comment_markdown(
        repo_name=repo.full_name,
        tool_name=inferred_tool,
        decision=decision,
        findings_total=scan.findings_total,
        findings_new=scan.findings_new,
        expose_details=settings.github_pr_comment_expose_details,
    )
    return scan, decision, comment_md, auto_resolved_count


def parse_github_webhook_payload(
    event_header: str, payload: dict[str, Any]
) -> dict[str, Any] | None:
    """Normalize real GitHub webhook events (PR, push, issue, fork, release, branch, workflow)."""
    ev = event_header.strip().lower()
    repo_name = str((payload.get("repository") or {}).get("full_name") or "")
    if not repo_name:
        return None
    sender = str((payload.get("sender") or {}).get("login") or "github")

    if ev == "pull_request":
        pr = payload.get("pull_request") or {}
        return {
            "repository": repo_name,
            "event_type": "pull_request",
            "action": str(payload.get("action") or ""),
            "actor": sender,
            "branch": str((pr.get("head") or {}).get("ref") or ""),
            "base_branch": str((pr.get("base") or {}).get("ref") or ""),
            "commit_sha": str((pr.get("head") or {}).get("sha") or ""),
            "pr_number": pr.get("number"),
            "fork_source": str(((pr.get("head") or {}).get("repo") or {}).get("full_name") or ""),
            "title": str(pr.get("title") or "")[:290],
            "status": "success" if pr.get("merged") else "pending",
            "html_url": str(pr.get("html_url") or ""),
        }

    if ev == "push":
        ref = str(payload.get("ref") or "")
        branch = ref.removeprefix("refs/heads/")
        head_commit = payload.get("head_commit") or {}
        return {
            "repository": repo_name,
            "event_type": "push",
            "action": "pushed",
            "actor": sender,
            "branch": branch,
            "commit_sha": str(payload.get("after") or head_commit.get("id") or ""),
            "title": str(head_commit.get("message") or f"Push to {branch}").splitlines()[0][:290],
            "status": "neutral",
            "html_url": str(payload.get("compare") or ""),
        }

    if ev == "workflow_run":
        wf = payload.get("workflow_run") or {}
        conclusion = str(wf.get("conclusion") or "pending").lower()
        valid_statuses = {"success", "failure", "cancelled", "neutral"}
        mapped_status = conclusion if conclusion in valid_statuses else "pending"
        return {
            "repository": repo_name,
            "event_type": "workflow_run",
            "action": str(payload.get("action") or ""),
            "actor": sender,
            "branch": str(wf.get("head_branch") or ""),
            "commit_sha": str(wf.get("head_sha") or ""),
            "workflow_name": str(wf.get("name") or ""),
            "title": f"Workflow: {wf.get('name') or 'CI'} ({conclusion})"[:290],
            "status": mapped_status,
            "html_url": str(wf.get("html_url") or ""),
        }

    if ev == "issues":
        issue = payload.get("issue") or {}
        return {
            "repository": repo_name,
            "event_type": "issue",
            "action": str(payload.get("action") or ""),
            "actor": sender,
            "issue_number": issue.get("number"),
            "title": str(issue.get("title") or "")[:290],
            "status": "neutral",
            "html_url": str(issue.get("html_url") or ""),
        }

    if ev == "release":
        rel = payload.get("release") or {}
        return {
            "repository": repo_name,
            "event_type": "release",
            "action": str(payload.get("action") or ""),
            "actor": sender,
            "tag_name": str(rel.get("tag_name") or ""),
            "title": str(rel.get("name") or rel.get("tag_name") or "Release")[:290],
            "status": "success",
            "html_url": str(rel.get("html_url") or ""),
        }

    if ev == "fork":
        forkee = payload.get("forkee") or {}
        return {
            "repository": repo_name,
            "event_type": "fork",
            "action": "forked",
            "actor": sender,
            "fork_source": str(forkee.get("full_name") or ""),
            "title": f"Forked to {forkee.get('full_name') or 'unknown'}"[:290],
            "status": "neutral",
            "html_url": str(forkee.get("html_url") or ""),
        }

    if ev in {"create", "delete"}:
        return {
            "repository": repo_name,
            "event_type": "branch",
            "action": f"{ev}_{payload.get('ref_type') or 'ref'}",
            "actor": sender,
            "branch": str(payload.get("ref") or ""),
            "title": f"{ev.capitalize()} {payload.get('ref_type')}: {payload.get('ref')}"[:290],
            "status": "neutral",
        }

    return None


def record_git_event(db: Session, repo: Repository, data: dict[str, Any]) -> GitEvent:
    event = GitEvent(
        repository_id=repo.id,
        event_type=str(data.get("event_type") or "commit"),
        action=str(data.get("action") or ""),
        actor=str(data.get("actor") or "unknown"),
        branch=str(data.get("branch") or ""),
        base_branch=str(data.get("base_branch") or ""),
        commit_sha=str(data.get("commit_sha") or ""),
        pr_number=data.get("pr_number"),
        issue_number=data.get("issue_number"),
        tag_name=str(data.get("tag_name") or ""),
        fork_source=str(data.get("fork_source") or ""),
        title=str(data.get("title") or "")[:290],
        status=str(data.get("status") or "neutral"),
        workflow_name=str(data.get("workflow_name") or ""),
        error_summary=str(data.get("error_summary") or ""),
        html_url=str(data.get("html_url") or ""),
        occurred_at=data.get("occurred_at") or datetime.now(UTC),
    )
    db.add(event)
    db.commit()
    db.refresh(event)
    return event


def decide_finding_exception(
    db: Session,
    *,
    exc: FindingException,
    approver: User,
    decision: str,
    decision_note: str,
) -> FindingException:
    """Approve or reject a risk-acceptance exception with strict separation of duties."""
    if approver.role not in {"admin", "appsec"}:
        raise PermissionError("Only AppSec or Admin users can decide risk exceptions.")
    if exc.requested_by_id == approver.id:
        raise PermissionError("Separation of duties: requester cannot approve their own exception.")
    if exc.status != "pending":
        raise ValueError(f"Exception is already {exc.status}.")

    now = datetime.now(UTC)
    exc.status = decision
    exc.approved_by_id = approver.id
    exc.decision_note = decision_note
    exc.decided_at = now

    finding = exc.finding
    old_status = finding.status
    if decision == "approved":
        finding.status = "risk_accepted"
    db.add(
        FindingEvent(
            finding_id=finding.id,
            actor_id=approver.id,
            event_type=f"exception_{decision}",
            old_status=old_status,
            new_status=finding.status,
            comment=decision_note or f"Exception {decision} by {approver.username}.",
        )
    )
    db.commit()
    db.refresh(exc)
    return exc
