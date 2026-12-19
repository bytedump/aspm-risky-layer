# ASPM Risky Layer

An intranet-ready **Application Security Posture Management (ASPM)** platform with deterministic firewall-style **Quality Gates**, full **Git/GitHub activity visibility**, multi-scanner **SARIF/JSON** normalization & deduplication, and **pluggable AI pre-triage** (local Ollama Zero-Data-Leak or Gemini API) that never replaces human review.

## Core Capabilities

1. **Git & GitHub Activity Visibility**
   - Unified dashboard tracking repositories, Pull Requests, commits, branches, forks, releases, issues, and GitHub Actions workflow runs (actor, timestamp, ref, status, errors).
2. **Multi-Scanner Ingestion & Normalization**
   - Universal **SARIF 2.1.0** parser plus native adapters for **Semgrep**, **Bandit**, **Trivy** (SCA, Container Image, IaC), **Gitleaks**, **Checkov**, **Hadolint**, **OSV-Scanner**, **pip-audit / outdated & orphan packages**, **CycloneDX/SPDX SBOM**, **OWASP ZAP**, and **Nuclei**.
   - Deterministic SHA-256 fingerprinting eliminates alert fatigue and cross-commit duplicates while preserving raw evidence.
3. **Contextual Risk Scoring & Deterministic Quality Gates**
   - Prioritizes findings using **CVSS**, **EPSS**, **CISA KEV**, asset criticality, exposure, reachability, and finding category.
   - Configurable firewall/SIEM-style ordered rules (`BLOCK`, `WARN`, `IGNORE`) — e.g., immediately block leaked `.env`/API keys, warn on high findings, baseline legacy findings, and honor time-bound AppSec-approved exceptions.
   - **AI never controls Quality Gate pass/fail decisions.**
4. **Pluggable, Non-Destructive AI Pre-Triage**
   - Supports **Ollama** (100% local Zero-Data-Leak mode with `AI_ALLOW_EXTERNAL=false`), **Gemini API**, or **Mock** mode.
   - Automatic secret redaction before outbound requests, content-hash caching, structured JSON validation, and side-by-side comparison of **raw findings** vs. **AI triage**.
5. **Enterprise Intranet Security & Operations**
   - First-run Admin bootstrap (open self-registration disabled), RBAC (`admin`, `appsec`, `developer`), Argon2 password hashing, **TOTP Authenticator 2FA** + optional **SMTP Email OTP**, CSRF protection, rate limiting, hashed API tokens, and immutable audit logs.
   - Admin **Storage & Health Monitor** (PostgreSQL size + disk usage alerts) and configurable **Data Retention** policies.

## Quick Start (Production / Intranet with Docker Compose)

```bash
git clone https://github.com/bytedump/aspm-risky-layer.git
cd aspm-risky-layer
cp .env.example .env
# Edit .env to set strong SECRET_KEY and database credentials
docker compose up -d --build
```

Open `http://localhost:8000/setup` to create your initial Admin account.

## Optional Test-Drive (Demo Data Seeding)

The application ships **100% clean** with zero fake data embedded in production code. If you want to evaluate the dashboard with realistic repositories, PRs, GitHub Actions runs, and multi-scanner SARIF/JSON findings:

```bash
# Against a running instance (creates sample repos, events, and ingests real SARIF/JSON fixtures via API)
python3 scripts/seed_demo.py --base-url http://localhost:8000
```

Do **not** run `scripts/seed_demo.py` against a production database.

## Integrating Target Repositories

Copy the drop-in workflows from [`workflows/`](workflows/) into your target repository's `.github/workflows/`:
- [`workflows/aspm-security-scan.yml`](workflows/aspm-security-scan.yml) — SAST (Semgrep, Bandit), SCA/SBOM/Outdated (Trivy, OSV-Scanner, pip-audit), Secrets (Gitleaks), Container/IaC (Trivy, Hadolint, Checkov).
- [`workflows/aspm-dast-scan.yml`](workflows/aspm-dast-scan.yml) — Dedicated DAST pipeline (OWASP ZAP & Nuclei) targeting ephemeral containers or staging URLs.

See [`docs/DEPLOY_INTRANET.md`](docs/DEPLOY_INTRANET.md) for Self-Hosted Runner setup, intranet hardening, and mandatory **Public vs. Private repository** security rules (including why `self-hosted` runners must **never** be used on public repositories and how to handle private-to-public repo conversions safely).

## Local Development & Verification

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

pytest --cov=app
ruff check .
mypy app
bandit -r app
```

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — System design, module boundaries, and data model.
- [`docs/DEPLOY_INTRANET.md`](docs/DEPLOY_INTRANET.md) — Corporate intranet & Self-Hosted Runner deployment guide.
- [`SECURITY.md`](SECURITY.md) — Vulnerability disclosure and security principles.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — TDD workflow and contribution guidelines.
- [`AGENTS.md`](AGENTS.md) — Engineering and security rules for contributors and AI agents.

## License

MIT — see [`LICENSE`](LICENSE).
