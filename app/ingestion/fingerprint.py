import hashlib


def normalize_path(raw_path: str) -> str:
    """Normalize relative scanner paths so identical files produce identical fingerprints."""
    cleaned = raw_path.strip().replace("\\", "/")
    for prefix in ("file://", "/github/workspace/", "/workspace/", "./"):
        if cleaned.startswith(prefix):
            cleaned = cleaned[len(prefix) :]
    return cleaned.lstrip("/")


def compute_fingerprint(
    *,
    category: str,
    rule_id: str,
    file_path: str,
    cve_id: str = "",
    package_name: str = "",
    snippet_or_location: str = "",
) -> str:
    """Compute a deterministic SHA-256 fingerprint for deduplication across scans and tools."""
    cat = category.strip().lower()
    norm_path = normalize_path(file_path).lower()
    norm_cve = cve_id.strip().upper()
    norm_pkg = package_name.strip().lower()
    norm_rule = rule_id.strip().lower()

    if cat in {"sca", "container", "sbom"} and (norm_cve or norm_pkg):
        # Cross-scanner deduplication key: same CVE + package + manifest/target matches
        # regardless of whether Trivy, OSV-Scanner, Grype, or pip-audit reported it.
        key = f"dep|{norm_cve or norm_rule}|{norm_pkg}|{norm_path}"
    elif cat == "secrets":
        key = f"secrets|{norm_rule}|{norm_path}|{snippet_or_location.strip()}"
    elif cat == "dast":
        key = f"dast|{norm_rule}|{norm_path}|{snippet_or_location.strip().lower()}"
    else:
        key = f"{cat}|{norm_rule}|{norm_path}|{snippet_or_location.strip()}"

    return hashlib.sha256(key.encode("utf-8")).hexdigest()
