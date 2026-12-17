"""Optional, pluggable AI pre-triage layer with Zero-Data-Leak intranet controls."""

from app.ai.providers import (
    AIProvider,
    AITriageOutput,
    ExternalAIBlockedError,
    GeminiProvider,
    MockAIProvider,
    OllamaProvider,
    build_triage_prompt,
    get_ai_provider,
)
from app.ai.triage_service import (
    compute_triage_content_hash,
    enqueue_ai_triage_job,
    process_pending_ai_jobs,
    run_ai_triage,
)

__all__ = [
    "AIProvider",
    "AITriageOutput",
    "ExternalAIBlockedError",
    "GeminiProvider",
    "MockAIProvider",
    "OllamaProvider",
    "build_triage_prompt",
    "compute_triage_content_hash",
    "enqueue_ai_triage_job",
    "get_ai_provider",
    "process_pending_ai_jobs",
    "run_ai_triage",
]
