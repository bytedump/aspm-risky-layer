# Architecture — ASPM Risky Layer

## 1. Overview

**ASPM Risky Layer** is an Application Security Posture Management (ASPM) orchestrator designed for corporate intranets and DevSecOps pipelines. It does **not** replace specialized scanners — it ingests, normalizes, deduplicates, enriches, scores, gates, and presents findings alongside Git/GitHub activity and optional AI pre-triage.

```text
GitHub (PR / Push / Release / Issue / Fork)
   │
   ▼
GitHub Actions (Self-Hosted Runner in Intranet OR Authenticated Tunnel)
   ├── SAST: Semgrep, Bandit
   ├── SCA / SBOM / Outdated / Orphan: Trivy, OSV-Scanner, pip-audit
   ├── Secrets: Gitleaks
   ├── Container / Docker: Trivy Image, Hadolint
   ├── IaC: Checkov, Trivy Config
   └── DAST (dedicated workflow): OWASP ZAP, Nuclei
   │
   ▼  HTTPS + Hashed Bearer Token (SARIF 2.1.0 / JSON)
ASPM Risky Layer (FastAPI + SQLAlchemy 2.x + PostgreSQL)
   1. Ingestion & Validation (size limits, secret redaction, raw payload store)
   2. Normalization (canonical finding schema)
   3. Deterministic Deduplication (SHA-256 fingerprint)
   4. Contextual Risk Scoring (CVSS, EPSS, KEV, Exposure, Criticality, Reachability)
   5. Deterministic Quality Gate (ordered BLOCK / WARN / IGNORE rules + baseline + exceptions)
   6. Optional Async/Job-Backed AI Triage (Ollama local Zero-Data-Leak / Gemini API / Mock)
   7. HTMX + Jinja2 Security Console (RBAC + Argon2 + TOTP/Email 2FA + Audit Log)
```

## 2. Core Architectural Boundaries

| Package | Responsibility | Coupling Rules |
|---|---|---|
| `app/core/` | Settings, Argon2 hashing, TOTP/Email 2FA, CSRF, rate limiting, secret redaction | Zero DB model imports |
| `app/models/` | SQLAlchemy 2.x synchronous ORM tables | Persistence schema only |
| `app/schemas/` | Pydantic v2 request/response DTOs & strict validation | No SQLAlchemy or business scoring |
| `app/ingestion/` | SARIF 2.1.0 + native scanner parsers, normalization, fingerprinting | Pure functions; easily unit-tested |
| `app/domain/` | Contextual risk scoring & deterministic Quality Gate engine | Pure domain logic; zero DB/HTTP |
| `app/ai/` | Pluggable AI triage (`Mock`, `Ollama`, `Gemini`), redaction, hash cache | Optional; never controls Quality Gate |
| `app/services/` | Transactional orchestration (ingest, auth, workflow, retention, jobs) | Coordinates domain + models |
| `app/api/` | JSON REST endpoints (`/api/v1/...`) | Independent of web templates |
| `app/web/` | HTMX + Jinja2 dashboard views | Calls services; CSRF + CSP protected |

## 3. Data Model Summary

- **`users`**: Local RBAC (`admin`, `appsec`, `developer`), Argon2 password hash, TOTP secret, recovery code hashes, 2FA method (`none`, `totp`, `email`), active state.
- **`repositories`**: Tracked Git repos with asset criticality (`low`/`medium`/`high`/`critical`), exposure (`internal`/`internet_facing`/`restricted`), default branch, and per-repo policy link.
- **`api_tokens`**: Scoped ingestion tokens stored strictly as SHA-256 hashes (never plaintext).
- **`git_events`**: Full Git/GitHub activity stream (PRs, pushes/commits, branches, forks, releases, issues, Actions workflow runs with actor, timestamp, ref, status, and URL).
- **`scans`**: Individual scanner executions linked to repo, commit SHA, branch, PR number, tool, category, status, optional raw payload (subject to retention purge), and Quality Gate result.
- **`findings`**: Deduplicated canonical vulnerabilities keyed by `(repository_id, fingerprint)` with raw evidence preserved, severity, category, CVE/CWE/CVSS/EPSS/KEV/reachability, package/SBOM metadata, risk score, lifecycle status (`new`, `triaging`, `confirmed`, `fixed`, `false_positive`, `risk_accepted`), and `first_seen_at`/`last_seen_at`.
- **`finding_events`**: Immutable status transition and comment history.
- **`finding_exceptions`**: Risk-acceptance workflow requiring justification, expiration date, requester, and separate AppSec/Admin approver (self-approval blocked).
- **`policies` & `policy_rules`**: Firewall/SIEM-style ordered Quality Gate rules (`BLOCK`, `WARN`, `IGNORE`) filtering by category, minimum severity, KEV/EPSS, and new-only (baseline mode).
- **`ai_triages`**: Structured AI pre-triage (`verdict`, `confidence`, `reasoning`, `suggested_fix`, `duplicate_hint`) cached by content hash; stored alongside—never replacing—raw findings.
- **`jobs`**: Persistent PostgreSQL-backed task queue for resilient background AI triage and retention runs.
- **`audit_logs`**: Security audit trail (logins, 2FA changes, user management, token issuance, exception approvals, retention purges).
- **`retention_settings`**: Admin-configurable raw payload retention window, auto-purge flag, and storage/database warning thresholds.

## 4. Security Design Decisions

1. **Deterministic Quality Gate:** AI latency, outage, or non-determinism can never approve or block a PR.
2. **Baseline Mode:** Existing legacy findings are tracked in posture metrics without blocking unrelated PRs unless explicitly configured.
3. **Zero-Data-Leak AI Option:** Setting `AI_ALLOW_EXTERNAL=false` enforces local-only providers (`ollama` or `mock`) and rejects external cloud API calls at runtime.
4. **Secret Hygiene:** Potential secrets in snippets are masked before persistence and before any AI prompt construction.
5. **First-Run Admin Bootstrap:** On an empty database, `/setup` creates the initial `admin` account once and permanently locks itself afterward; open self-registration is disabled.
6. **Parameterized Queries & Input Bounds:** All DB operations use SQLAlchemy 2.x bound parameters; ingestion payloads enforce configurable byte limits (`MAX_INGEST_PAYLOAD_BYTES`).
