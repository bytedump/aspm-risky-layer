from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class SetupAdminRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9._-]+$")
    email: str = Field(min_length=5, max_length=255)
    full_name: str = Field(min_length=2, max_length=128)
    password: str = Field(min_length=10, max_length=128)


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class Verify2FARequest(BaseModel):
    code: str = Field(min_length=4, max_length=32)


class CreateUserRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9._-]+$")
    email: str = Field(min_length=5, max_length=255)
    full_name: str = Field(min_length=2, max_length=128)
    password: str = Field(min_length=10, max_length=128)
    role: Literal["admin", "appsec", "developer"] = "developer"
    must_change_password: bool = False
    repository_ids: list[int] = Field(default_factory=list)


class UpdateUserRequest(BaseModel):
    role: Literal["admin", "appsec", "developer"] | None = None
    is_active: bool | None = None
    repository_ids: list[int] | None = None


class RepositoryCreateRequest(BaseModel):
    full_name: str = Field(min_length=3, max_length=200)
    default_branch: str = Field(default="main", max_length=100)
    url: str = Field(default="", max_length=500)
    criticality: Literal["low", "medium", "high", "critical"] = "medium"
    exposure: Literal["internal", "restricted", "internet_facing"] = "internal"
    owner_team: str = Field(default="default", max_length=100)
    policy_id: int | None = None


class TokenCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    scopes: str = Field(default="ingest,gate,events", max_length=200)
    expires_days: int | None = Field(default=90, ge=1, le=365)


class GitEventCreateRequest(BaseModel):
    repository: str = Field(min_length=3, max_length=200)
    event_type: Literal[
        "pull_request",
        "push",
        "commit",
        "issue",
        "branch",
        "fork",
        "release",
        "workflow_run",
    ]
    action: str = Field(default="", max_length=48)
    actor: str = Field(default="unknown", max_length=100)
    branch: str = Field(default="", max_length=150)
    base_branch: str = Field(default="", max_length=150)
    commit_sha: str = Field(default="", max_length=64)
    pr_number: int | None = None
    issue_number: int | None = None
    tag_name: str = Field(default="", max_length=100)
    fork_source: str = Field(default="", max_length=200)
    title: str = Field(default="", max_length=300)
    status: Literal["success", "failure", "pending", "neutral", "cancelled"] = "neutral"
    workflow_name: str = Field(default="", max_length=150)
    error_summary: str = Field(default="", max_length=4000)
    html_url: str = Field(default="", max_length=500)
    occurred_at: datetime | None = None


class ScanIngestRequest(BaseModel):
    repository: str = Field(min_length=3, max_length=200)
    commit_sha: str = Field(default="", max_length=64)
    branch: str = Field(default="", max_length=150)
    pr_number: int | None = None
    actor: str = Field(default="", max_length=100)
    workflow_run_id: str = Field(default="", max_length=100)
    format_hint: str = Field(default="auto", max_length=32)
    tool_hint: str = Field(default="", max_length=64)
    raw_payload: str = Field(min_length=2)
    run_ai_triage: bool = False


class FindingStatusUpdateRequest(BaseModel):
    status: Literal["new", "triaging", "confirmed", "fixed", "false_positive", "risk_accepted"]
    comment: str = Field(default="", max_length=2000)


class ExceptionCreateRequest(BaseModel):
    justification: str = Field(min_length=5, max_length=2000)
    expires_at: datetime


class ExceptionDecisionRequest(BaseModel):
    decision: Literal["approved", "rejected"]
    decision_note: str = Field(default="", max_length=2000)


class AITriageFeedbackRequest(BaseModel):
    agreement: Literal["agreed", "disagreed"]


class PolicyCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=100)
    description: str = Field(default="", max_length=1000)
    is_default: bool = False
    baseline_mode: bool = True


class PolicyRuleCreateRequest(BaseModel):
    priority: int = Field(default=50, ge=1, le=1000)
    name: str = Field(min_length=2, max_length=128)
    enabled: bool = True
    action: Literal["block", "warn", "ignore"] = "block"
    category: Literal["any", "sast", "sca", "secrets", "container", "iac", "dast", "sbom"] = "any"
    min_severity: Literal["info", "low", "medium", "high", "critical"] = "high"
    require_kev: bool = False
    min_epss: float | None = Field(default=None, ge=0.0, le=1.0)
    new_only: bool = True
    file_pattern: str | None = Field(default=None, max_length=255)
    description: str = Field(default="", max_length=1000)


class RetentionUpdateRequest(BaseModel):
    raw_payload_retention_days: int = Field(ge=1, le=3650)
    auto_purge_enabled: bool = False
    disk_alert_threshold_percent: int = Field(ge=10, le=99)
    db_alert_threshold_mb: int = Field(ge=64, le=1048576)
