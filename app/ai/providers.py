import json
from typing import Literal, Protocol

import httpx
from pydantic import BaseModel, Field

from app.core.config import Settings
from app.core.redaction import redact_secrets


class ExternalAIBlockedError(RuntimeError):
    """Raised when an external AI provider is requested while AI_ALLOW_EXTERNAL=false."""


class AIProviderError(RuntimeError):
    """Raised when an AI provider call fails or returns invalid structured JSON."""


class AITriageOutput(BaseModel):
    verdict: Literal[
        "true_positive",
        "likely_true_positive",
        "needs_review",
        "likely_false_positive",
    ]
    confidence: float = Field(ge=0.0, le=1.0)
    reasoning: str = Field(min_length=5, max_length=2000)
    suggested_fix: str = Field(default="", max_length=2000)
    duplicate_group_hint: str = Field(default="", max_length=200)


class AIProvider(Protocol):
    provider_name: str
    model_name: str

    def triage(
        self,
        *,
        title: str,
        category: str,
        severity: str,
        rule_id: str,
        file_path: str,
        description: str,
        code_snippet: str,
        cve_id: str,
        cwe_id: str,
    ) -> AITriageOutput: ...


def build_triage_prompt(
    *,
    title: str,
    category: str,
    severity: str,
    rule_id: str,
    file_path: str,
    description: str,
    code_snippet: str,
    cve_id: str,
    cwe_id: str,
) -> str:
    """Build a strictly redacted prompt requesting structured JSON triage output."""
    safe_title = redact_secrets(title)
    safe_desc = redact_secrets(description)[:1200]
    safe_snippet = redact_secrets(code_snippet)[:1200]

    return (
        "You are an Application Security (AppSec) triage assistant. "
        "You DO NOT replace human reviewers or approve/block PRs; you only provide structured "
        "pre-triage and deduplication hints.\n\n"
        "Respond ONLY with valid JSON matching this exact schema:\n"
        '{"verdict": "true_positive|likely_true_positive|needs_review|likely_false_positive", '
        '"confidence": 0.0-1.0, "reasoning": "...", "suggested_fix": "...", '
        '"duplicate_group_hint": "short-canonical-group-key"}\n\n'
        f"Title: {safe_title}\n"
        f"Category: {category}\n"
        f"Severity: {severity}\n"
        f"Rule ID: {rule_id}\n"
        f"File / Target: {file_path}\n"
        f"CVE: {cve_id or 'N/A'} | CWE: {cwe_id or 'N/A'}\n"
        f"Description: {safe_desc}\n"
        f"Snippet (redacted): {safe_snippet or 'N/A'}\n"
    )


def _extract_json_object(raw_text: str) -> str:
    text = raw_text.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if len(lines) >= 3:
            text = "\n".join(lines[1:-1]).strip()
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end <= start:
        raise AIProviderError("AI response did not contain a JSON object.")
    return text[start : end + 1]


class MockAIProvider:
    """Deterministic local heuristic provider for tests and offline evaluation."""

    provider_name = "mock"
    model_name = "aspm-heuristic-mock-v1"

    def triage(
        self,
        *,
        title: str,
        category: str,
        severity: str,
        rule_id: str,
        file_path: str,
        description: str,
        code_snippet: str,
        cve_id: str,
        cwe_id: str,
    ) -> AITriageOutput:
        lower_path = file_path.lower()
        lower_title = title.lower()
        group_key = f"{category}:{(cve_id or cwe_id or rule_id).lower()}"

        if any(tok in lower_path for tok in ("tests/", "fixtures/", "mock", "example")):
            return AITriageOutput(
                verdict="likely_false_positive",
                confidence=0.81,
                reasoning=(
                    f"Finding located inside test/fixture path ({file_path}). "
                    "Human reviewer should confirm it is non-production data before dismissing."
                ),
                suggested_fix=(
                    "If confirmed non-production, mark as false positive or add a scoped "
                    "Quality Gate ignore rule."
                ),
                duplicate_group_hint=group_key,
            )

        if category == "secrets" or ".env" in lower_path:
            return AITriageOutput(
                verdict="true_positive",
                confidence=0.94,
                reasoning=(
                    "Credential or environment secret exposure detected in repository path. "
                    "Deleting the file alone does not purge git history."
                ),
                suggested_fix=(
                    "1) Revoke and rotate the exposed credential immediately; "
                    "2) Remove from git history; 3) Inject via secret manager or CI secrets."
                ),
                duplicate_group_hint=group_key,
            )

        if cve_id or category in {"sca", "container"}:
            return AITriageOutput(
                verdict="likely_true_positive",
                confidence=0.86,
                reasoning=(
                    f"Known vulnerability ({cve_id or rule_id}) in dependency/image component. "
                    "Confirm reachability and upgrade to patched version."
                ),
                suggested_fix=(
                    "Upgrade the affected package or base Docker image to the fixed release "
                    "and regenerate lockfiles."
                ),
                duplicate_group_hint=group_key,
            )

        if severity in {"critical", "high"} or "injection" in lower_title:
            return AITriageOutput(
                verdict="likely_true_positive",
                confidence=0.84,
                reasoning=(
                    f"High-impact {category.upper()} finding ({cwe_id or rule_id}) in "
                    f"{file_path or 'target'}. Prioritize human code review and remediation."
                ),
                suggested_fix=(
                    "Apply parameterized queries or strict input validation and add a "
                    "regression security test."
                ),
                duplicate_group_hint=group_key,
            )

        return AITriageOutput(
            verdict="needs_review",
            confidence=0.65,
            reasoning=(
                f"Moderate/low {category.upper()} alert ({rule_id}) requires developer "
                "context to confirm exploitability."
            ),
            suggested_fix=(
                "Review surrounding code or configuration and harden according to "
                "OWASP guidelines."
            ),
            duplicate_group_hint=group_key,
        )


class OllamaProvider:
    """100% local/intranet AI provider using Ollama's HTTP JSON API (Zero-Data-Leak)."""

    provider_name = "ollama"

    def __init__(self, base_url: str, model_name: str, timeout: int = 30) -> None:
        self.base_url = base_url.rstrip("/")
        self.model_name = model_name
        self.timeout = timeout

    def triage(
        self,
        *,
        title: str,
        category: str,
        severity: str,
        rule_id: str,
        file_path: str,
        description: str,
        code_snippet: str,
        cve_id: str,
        cwe_id: str,
    ) -> AITriageOutput:
        prompt = build_triage_prompt(
            title=title,
            category=category,
            severity=severity,
            rule_id=rule_id,
            file_path=file_path,
            description=description,
            code_snippet=code_snippet,
            cve_id=cve_id,
            cwe_id=cwe_id,
        )
        try:
            resp = httpx.post(
                f"{self.base_url}/api/generate",
                json={
                    "model": self.model_name,
                    "prompt": prompt,
                    "format": "json",
                    "stream": False,
                },
                timeout=self.timeout,
            )
            resp.raise_for_status()
            raw_text = str(resp.json().get("response") or "")
            parsed = json.loads(_extract_json_object(raw_text))
            return AITriageOutput.model_validate(parsed)
        except Exception as exc:
            raise AIProviderError(f"Ollama triage failed: {exc}") from exc


class GeminiProvider:
    """Cloud AI provider using Google Gemini REST API (requires AI_ALLOW_EXTERNAL=true)."""

    provider_name = "gemini"

    def __init__(self, api_key: str, model_name: str, timeout: int = 30) -> None:
        if not api_key:
            raise AIProviderError("GEMINI_API_KEY is not configured.")
        self.api_key = api_key
        self.model_name = model_name
        self.timeout = timeout

    def triage(
        self,
        *,
        title: str,
        category: str,
        severity: str,
        rule_id: str,
        file_path: str,
        description: str,
        code_snippet: str,
        cve_id: str,
        cwe_id: str,
    ) -> AITriageOutput:
        prompt = build_triage_prompt(
            title=title,
            category=category,
            severity=severity,
            rule_id=rule_id,
            file_path=file_path,
            description=description,
            code_snippet=code_snippet,
            cve_id=cve_id,
            cwe_id=cwe_id,
        )
        url = (
            f"https://generativelanguage.googleapis.com/v1beta/models/"
            f"{self.model_name}:generateContent"
        )
        try:
            resp = httpx.post(
                url,
                headers={"x-goog-api-key": self.api_key},
                json={
                    "contents": [{"parts": [{"text": prompt}]}],
                    "generationConfig": {"responseMimeType": "application/json"},
                },
                timeout=self.timeout,
            )
            resp.raise_for_status()
            body = resp.json()
            text = body["candidates"][0]["content"]["parts"][0]["text"]
            parsed = json.loads(_extract_json_object(str(text)))
            return AITriageOutput.model_validate(parsed)
        except Exception as exc:
            raise AIProviderError(f"Gemini triage failed: {exc}") from exc


def get_ai_provider(settings: Settings) -> AIProvider | None:
    """Instantiate the configured AI provider while enforcing intranet Zero-Data-Leak policy."""
    mode = settings.ai_provider.lower()
    if mode == "none":
        return None
    if mode == "mock":
        return MockAIProvider()
    if mode == "ollama":
        return OllamaProvider(
            base_url=settings.ollama_base_url,
            model_name=settings.ollama_model,
            timeout=settings.ai_timeout_seconds,
        )
    if mode == "gemini":
        if not settings.ai_allow_external:
            raise ExternalAIBlockedError(
                "External AI provider 'gemini' is blocked because AI_ALLOW_EXTERNAL=false "
                "(Zero-Data-Leak intranet mode). Switch to local Ollama or enable external AI."
            )
        return GeminiProvider(
            api_key=settings.gemini_api_key,
            model_name=settings.gemini_model,
            timeout=settings.ai_timeout_seconds,
        )
    return None
