#!/usr/bin/env python3
"""Zero-dependency CLI client for GitHub Actions runners to submit reports to ASPM Risky Layer.

Privacy-first by default:
- Never prints vulnerability titles, severities, scanner names, finding counts, file paths,
  or internal ASPM URLs to GitHub logs or PR comments unless explicitly opted-in via
  `--verbose-local` (or `ASPM_VERBOSE_LOCAL=true`) for local terminal debugging.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path


def _post_json(url: str, token: str, payload: dict[str, object]) -> dict[str, object]:
    if not url.startswith(("http://", "https://")):
        raise ValueError("ASPM_URL must start with http:// or https://")
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(  # noqa: S310
        url,
        data=data,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=60) as resp:  # noqa: S310
        return dict(json.loads(resp.read().decode("utf-8")))


def _gate_badge(gate_status: str) -> str:
    normalized = gate_status.strip().lower()
    if normalized == "fail":
        return "BLOCKED"
    if normalized == "warn":
        return "WARN"
    return "PASSED"


def build_public_safe_comment(gate_status: str) -> str:
    """Build a minimal PR comment that withholds all vulnerability details from GitHub."""
    badge = _gate_badge(gate_status)
    return "\n".join(
        [
            f"## ASPM Risky Layer — Quality Gate: **{badge}**",
            "",
            f"- **Status:** `{badge}`",
            "- Security findings and technical details are intentionally withheld from GitHub. "
            "Sign in to the private ASPM Risky Layer dashboard to view findings and remediation guidance.",
            "",
            "_Deterministic Quality Gate evaluated by ASPM Risky Layer._",
        ]
    )


def format_console_summary(result: dict[str, object], *, public_safe: bool) -> str:
    gate_status = str(result.get("gate_status", "pass"))
    if public_safe:
        return (
            f"[ASPM Risky Layer] quality_gate={_gate_badge(gate_status)} "
            "(details available only in the private ASPM dashboard)"
        )
    resolved = result.get("findings_resolved", 0)
    return (
        f"[ASPM Risky Layer] scan=#{result.get('scan_id')} tool={result.get('tool_name')} "
        f"findings={result.get('findings_total')} (new={result.get('findings_new')}, "
        f"resolved={resolved}) gate={gate_status.upper()}"
    )


def _env_truthy(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes"}


def main() -> int:
    parser = argparse.ArgumentParser(description="Submit scanner results to ASPM Risky Layer")
    parser.add_argument("--aspm-url", default=os.environ.get("ASPM_URL", ""))
    parser.add_argument("--token", default=os.environ.get("ASPM_TOKEN", ""))
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", ""))
    parser.add_argument("--commit-sha", default=os.environ.get("GITHUB_SHA", ""))
    parser.add_argument("--branch", default=os.environ.get("GITHUB_REF_NAME", ""))
    parser.add_argument("--actor", default=os.environ.get("GITHUB_ACTOR", "github-actions"))
    parser.add_argument("--pr-number", type=int, default=None)
    parser.add_argument("--tool", default="")
    parser.add_argument("--format", default="auto")
    parser.add_argument("--report", required=True, help="Path to SARIF or JSON scanner output")
    parser.add_argument("--run-ai", action="store_true")
    parser.add_argument("--comment-out", default="", help="Optional path to save PR markdown")
    parser.add_argument(
        "--public-safe",
        action="store_true",
        default=True,
        help="Privacy-first redaction mode (enabled by default; retained for compatibility).",
    )
    parser.add_argument(
        "--verbose-local",
        action="store_true",
        default=_env_truthy("ASPM_VERBOSE_LOCAL"),
        help=(
            "Opt-in detailed console/PR output for local terminal debugging ONLY. "
            "Never enable in GitHub Actions workflows."
        ),
    )
    args = parser.parse_args()
    private_mode = not bool(args.verbose_local)

    if not args.aspm_url or not args.token or not args.repo:
        print("Error: --aspm-url, --token, and --repo are required.", file=sys.stderr)
        return 2

    report_path = Path(args.report)
    if not report_path.exists():
        print("Warning: scanner report file not found; skipping.", file=sys.stderr)
        return 0

    raw_payload = report_path.read_text(encoding="utf-8")
    endpoint = f"{args.aspm_url.rstrip('/')}/api/v1/ingest/scan"

    try:
        result = _post_json(
            endpoint,
            args.token,
            {
                "repository": args.repo,
                "commit_sha": args.commit_sha,
                "branch": args.branch,
                "pr_number": args.pr_number,
                "actor": args.actor,
                "workflow_run_id": os.environ.get("GITHUB_RUN_ID", ""),
                "format_hint": args.format,
                "tool_hint": args.tool,
                "raw_payload": raw_payload,
                "run_ai_triage": args.run_ai,
            },
        )
    except urllib.error.HTTPError as exc:
        if private_mode:
            print(
                f"ASPM ingestion failed with HTTP {exc.code} "
                "(details suppressed — check the private ASPM dashboard).",
                file=sys.stderr,
            )
        else:
            body = exc.read().decode("utf-8", errors="replace")
            print(f"ASPM ingestion HTTP {exc.code}: {body}", file=sys.stderr)
        return 2
    except Exception as exc:  # noqa: BLE001
        if private_mode:
            print(
                "ASPM ingestion failed (connection details suppressed — check the private ASPM dashboard).",
                file=sys.stderr,
            )
        else:
            print(f"ASPM ingestion failed: {exc}", file=sys.stderr)
        return 2

    gate_status = str(result.get("gate_status", "pass"))
    print(format_console_summary(result, public_safe=private_mode))

    if args.comment_out:
        if private_mode:
            Path(args.comment_out).write_text(
                build_public_safe_comment(gate_status), encoding="utf-8"
            )
        else:
            comment_md = str(result.get("pr_comment_markdown", ""))
            if comment_md:
                Path(args.comment_out).write_text(comment_md, encoding="utf-8")

    if gate_status == "fail":
        print("Deterministic Quality Gate BLOCKED this change.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
