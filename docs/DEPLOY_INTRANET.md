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
