# Project Status — ASPM Risky Layer

> Repository source of truth for progress, decisions, and upcoming milestones.

## Confirmed Architecture & Decisions

- **Project Name:** ASPM Risky Layer (`aspm-risky-layer`)
- **Stack:** Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2.x (sync), Alembic, PostgreSQL, HTMX + Jinja2, Docker Compose
- **Authentication:** First-run Admin bootstrap, local Argon2 accounts, RBAC (`admin`, `appsec`, `developer`), TOTP Authenticator 2FA + optional SMTP email OTP. (GitHub OAuth intentionally deferred.)
- **Quality Gate:** Deterministic, firewall/SIEM-style ordered rules (`BLOCK`, `WARN`, `IGNORE`), baseline vs. new finding support, and formal risk-acceptance exceptions with separate approver.
- **AI Triage:** Pluggable (`mock`, `ollama`, `gemini`), optional, persistent DB job queue, secret redaction, hash cache, Zero-Data-Leak intranet switch (`AI_ALLOW_EXTERNAL=false`), raw findings always preserved.
- **Deployment Target:** Corporate intranet via Docker Compose + Self-Hosted GitHub Actions Runner.

## Milestones

- [x] Repository bootstrap, security policies, architecture docs, and toolchain config
- [x] Database models & Alembic migrations (TDD)
- [x] Universal SARIF 2.1.0 + native scanner parsers & deterministic deduplication (TDD)
- [x] Contextual risk scoring & deterministic Quality Gate engine (TDD)
- [x] Auth, RBAC, 2FA (TOTP + Email OTP), CSRF, rate limiting, audit & storage retention (TDD)
- [x] Pluggable AI triage layer (`Mock`, `Ollama`, `Gemini`) & job queue (TDD)
- [x] REST API, GitHub Events/Webhooks & HTMX + Jinja2 Security Console
- [x] Reusable GitHub Actions workflows, hardened Dockerfile, Compose & `scripts/seed_demo.py`
- [x] End-to-end verification (pytest, ruff, mypy, bandit, live Docker + Postgres) & GitHub publication
- [x] Post-audit web RBAC anti-IDOR hardening, shared login rate limiting (PR #8), and Public vs. Private repository threat-model documentation
