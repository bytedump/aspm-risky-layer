# AGENTS.md — Repository Engineering & Security Contract

This file defines mandatory rules for human contributors and AI coding agents working on **ASPM Risky Layer**.

## Core Architecture Principles

1. **ASPM Orchestrator, Not a Raw Scanner:** Ingest, normalize (SARIF 2.1.0 + native JSON), deduplicate, enrich with context, score, evaluate deterministic Quality Gates, and expose raw + AI-assisted triage side by side.
2. **Deterministic Quality Gate:** AI must **never** decide PR pass/fail. Gates evaluate deterministic ordered rules (`BLOCK`, `WARN`, `IGNORE`) considering severity, category, KEV/EPSS, baseline vs. new findings, and formally approved exceptions.
3. **AI Is Optional, Pluggable, and Non-Destructive:**
   - The platform must function 100% without AI configured.
   - Raw scanner findings must always remain visible before and after AI triage.
   - Always redact secrets before outbound AI API calls; honor `AI_ALLOW_EXTERNAL=false` (Zero-Data-Leak intranet mode).
4. **Separation of Concerns:** Keep Pydantic schemas (`app/schemas/`), domain logic (`app/domain/`), SQLAlchemy models (`app/models/`), ingestion (`app/ingestion/`), and AI providers (`app/ai/`) cleanly decoupled.
5. **No Demo Pollution in Production Code:** Sample/demo seeding lives strictly in `scripts/seed_demo.py` — never embed dummy data or mock endpoints inside production routes.

## Engineering Discipline

- **TDD (Red → Green → Refactor):** Write tests before implementation for parsers, deduplication, scoring, Quality Gate, auth/2FA, retention, and AI triage.
- **Never delete or weaken tests** just to force a green build.
- **Small, frequent Conventional Commits** on feature branches merged cleanly to `main`.
- **Never commit secrets** (`.env`, API keys, tokens, private keys).
- **Keep `docs/STATUS.md` updated** at every milestone so project memory lives in the repository.
- **Security by default:** parameterized ORM queries, strict Pydantic input limits, Argon2 password hashing, TOTP/Email 2FA, CSRF protection, security headers, hashed API tokens, non-root Docker images, and SHA-pinned GitHub Actions.
