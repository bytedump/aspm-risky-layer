# Corporate Intranet Deployment Guide

**ASPM Risky Layer** is designed to run inside private corporate networks (LAN/VPN) without exposing its web dashboard or private source metadata to the public internet.

## Recommended Architecture: Self-Hosted GitHub Actions Runner

When repositories live on GitHub.com (private or internal) and the ASPM server runs on an intranet IP (e.g., `https://aspm.corp.local` or `http://10.10.20.50:8000`):

```text
[ GitHub.com ]
      ▲
      │  Outbound HTTPS only (port 443) — no inbound firewall rules required
──────┼─────────────── Corporate Firewall ────────────────────────────────
      │
[ GitHub Self-Hosted Runner ] ──(1) Scan repo & POST SARIF──▶ [ ASPM Risky Layer ]
      │                                                         (PostgreSQL + App)
      └───────────────────────(2) Receive PASS / FAIL ◀─────────┘
```

### Why Self-Hosted Runners for Intranets?
- **Zero internet exposure:** Neither the ASPM dashboard nor the ingestion API needs a public IP or open firewall port.
- **Private code stays internal:** Scanners execute on corporate infrastructure; private source code never leaves the internal network during analysis.
- **Local AI Zero-Data-Leak:** Pair with an internal **Ollama** server (`AI_PROVIDER=ollama`, `AI_ALLOW_EXTERNAL=false`) so AI triage never transmits snippets externally.

## Step-by-Step Setup

### 1. Deploy ASPM Risky Layer with Docker Compose
```bash
cp .env.example .env
# Edit .env: set a strong SECRET_KEY, strong POSTGRES_PASSWORD, COOKIE_SECURE=true (behind TLS)
docker compose up -d --build
```

### 2. Reverse Proxy with Internal TLS (Recommended)
Place Nginx, Caddy, or Traefik in front of port `8000` using your organization's internal CA certificate so sessions, passwords, and 2FA codes travel over HTTPS (`COOKIE_SECURE=true`).

### 3. Initial Admin Bootstrap
1. Open `https://aspm.corp.local/setup` from the intranet.
2. Create the initial `admin` account (this endpoint locks permanently once the first admin exists).
3. Enable **TOTP 2FA** (Google/Microsoft Authenticator/Authy) on the admin account.
4. Create `appsec` and `developer` accounts in **Admin → Users** and enforce 2FA.

### 4. Register Repositories & Issue Ingestion Tokens
1. Go to **Repositories → Add Repository** and set criticality and exposure.
2. Generate an **Ingestion API Token** (copy it once; only its SHA-256 hash is stored).
3. In your target GitHub repository (**Settings → Secrets and variables → Actions**), configure:
   - `ASPM_URL`: `https://aspm.corp.local` (reachable by your Self-Hosted Runner)
   - `ASPM_TOKEN`: `<generated-token>`

### 5. Install a GitHub Self-Hosted Runner Inside the Intranet
Follow GitHub's official runner registration under **Repo/Org Settings → Actions → Runners → New self-hosted runner** and assign the label `self-hosted` (or `intranet-aspm`). Copy `workflows/aspm-security-scan.yml` (and optionally `workflows/aspm-dast-scan.yml`) into your target repository's `.github/workflows/`.

### 6. Alternative Architecture: GitHub-Hosted Runners + Cloudflare Tunnel
If your team prefers GitHub-hosted cloud runners, expose **only** `/api/v1/ingest/*` and `/api/v1/webhooks/github` through a reverse proxy or Cloudflare Tunnel protected by TLS + API tokens/HMAC signatures, while keeping `/login` and `/` restricted to internal IP ranges or VPN.

### 7. Backup & Data Retention
- Schedule daily PostgreSQL backups using `pg_dump` from the `db` service.
- Configure **Admin → Storage & Retention** to set disk/DB warning thresholds and automatic purging of raw scanner payloads older than your compliance window (e.g., 90 or 180 days).

---

## Public vs. Private Repositories — Threat Model & Hardening

**ASPM Risky Layer** can monitor both **private/internal** and **public** GitHub repositories, but their threat models differ significantly. Follow these mandatory rules when integrating public repositories:

| Security Control | Private / Internal Repository | Public Repository |
|---|---|---|
| **Actions Runner** | `self-hosted` inside corporate intranet (recommended) | **NEVER use `self-hosted`!** Always use ephemeral `ubuntu-latest` GitHub-hosted runners |
| **Workflow Logs & PR Comments** | Restricted to authorized repository members | Publicly readable on the internet — suppress raw scanner dumps and sensitive finding details |
| **External Fork PRs** | Rare / internally controlled | GitHub withholds `ASPM_TOKEN` from fork PRs by design; require maintainer approval for outside collaborators |

### 1. Never Connect Intranet Self-Hosted Runners to Public Repositories
On a public repository, any unauthenticated user can open a Pull Request modifying build scripts, tests, or workflow files. Running untrusted PR code on a corporate `self-hosted` runner grants remote code execution (RCE) inside your private network.
- **Required mitigation:** Always set `runs-on: ubuntu-latest` for public repositories and route scan submissions to an isolated/DMZ ingestion endpoint (`/api/v1/ingest/scan`) protected by TLS and scoped Bearer tokens, while keeping the ASPM web dashboard restricted to intranet/VPN.

### 2. Protect Vulnerability Confidentiality in Public Logs & PR Comments
Even though findings stored inside **ASPM Risky Layer** remain protected behind Argon2 authentication, RBAC, and 2FA, **GitHub Actions logs and PR comments on public repos are visible to everyone**.
- Do not echo raw SARIF/JSON scanner output or exploit details to workflow stdout.
- Keep public PR comments minimal (e.g., *"Quality Gate: BLOCKED — inspect details in the internal ASPM console"*).

### 3. External Fork PRs & Preventing *Pwn Request* Attacks
GitHub intentionally blocks repository `Secrets` (including `ASPM_TOKEN`) on `pull_request` workflows triggered from external forks.
- Enable **Settings → Actions → General → Fork pull request workflows → Require approval for all outside collaborators**.
- **Never** use `pull_request_target` to check out and execute untrusted PR code with access to `ASPM_TOKEN` (a classic CI/CD takeover vector known as a *Pwn Request*).

### 4. Private-to-Public Repository Conversion Hazard
Changing an existing private repository's visibility to **Public** immediately exposes historical artifacts that were previously private:
1. **Complete Git history (`git log`):** deleted files, legacy credentials, internal hostnames/IPs, and commit messages.
2. **GitHub Actions workflow logs:** retained for up to **90 days** by default (potentially containing runner hostnames or scanner output).
3. **Historical Issues, Pull Requests, and bot/reviewer comments.**

**Safe publication procedure:** Audit the codebase with Gitleaks and inspect for internal URLs/IPs, publish into a **fresh public repository** (or a clean orphan commit without legacy history, Actions logs, or internal PR discussions), switch workflows to `runs-on: ubuntu-latest`, and rotate any previously issued `ASPM_TOKEN` values.

