# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `main`  | Yes       |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

If you discover a security vulnerability in **ASPM Risky Layer**, please report it responsibly:

1. Use **GitHub Private Vulnerability Reporting** under the **Security** tab of this repository (preferred).
2. Include a clear description, reproduction steps, impact assessment, and any suggested remediation.

### What to Expect

- **Acknowledgment:** within 72 hours.
- **Triage & severity assessment:** within 7 business days.
- **Fix & coordinated disclosure:** prioritized by severity (Critical/High patched immediately).

## Security Principles of This Project

- **Deterministic Quality Gate:** AI triage never controls pass/fail merge decisions.
- **Secret Redaction:** Secrets and credentials are redacted prior to storage or outbound AI requests.
- **Least Privilege:** Containers run as non-root users; GitHub Actions workflows pin actions by commit SHA and use minimal `permissions`.
- **Intranet-First Architecture:** Designed to run inside corporate networks using Self-Hosted Runners without exposing the dashboard to the public internet.
