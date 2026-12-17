# Contributing to ASPM Risky Layer

Thank you for your interest in contributing to **ASPM Risky Layer**!

## Development Workflow

1. **Branching:** Never commit directly to `main`. Create a descriptive branch (`feat/...`, `fix/...`, `sec/...`, `docs/...`).
2. **TDD First:** Write failing tests first (Red), implement the minimal fix/feature (Green), then refactor cleanly.
3. **Small, Frequent Commits:** Follow [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `test:`, `sec:`, `ci:`, `docs:`, `refactor:`).
4. **Never Weakening Tests:** Do not delete or weaken existing tests to make CI pass.
5. **Security Checks:** Ensure all checks pass locally before opening a Pull Request:
   ```bash
   pytest --cov=app
   ruff check .
   mypy app
   bandit -r app
   ```

## Architectural Boundaries

Keep strict separation between:
- `app/schemas/` — Pydantic API request/response validation contracts.
- `app/domain/` — Pure business logic (risk scoring, Quality Gate rules) free of database or HTTP coupling.
- `app/models/` — SQLAlchemy ORM database models.
- `app/ingestion/` — Scanner adapters (SARIF/JSON), normalization, and deterministic fingerprinting.
- `app/ai/` — Optional, pluggable AI triage providers with secret redaction and fallback safety.

## Pull Request Checklist

- [ ] Unit and/or integration tests cover new behavior.
- [ ] No secrets, tokens, or `.env` files committed.
- [ ] New dependencies justified in PR description.
- [ ] `docs/STATUS.md` updated if completing a milestone.
