from dataclasses import dataclass

_SEVERITY_BASE: dict[str, float] = {
    "critical": 72.0,
    "high": 54.0,
    "medium": 32.0,
    "low": 14.0,
    "info": 5.0,
}

_EXPOSURE_DELTA: dict[str, float] = {
    "internet_facing": 12.0,
    "restricted": 4.0,
    "internal": 0.0,
}

_CRITICALITY_DELTA: dict[str, float] = {
    "critical": 10.0,
    "high": 6.0,
    "medium": 2.0,
    "low": -4.0,
}

_REACHABILITY_DELTA: dict[str, float] = {
    "reachable": 8.0,
    "unknown": 0.0,
    "unreachable": -12.0,
}

_CATEGORY_DELTA: dict[str, float] = {
    "secrets": 16.0,
    "dast": 6.0,
    "container": 2.0,
    "iac": 2.0,
    "sca": 0.0,
    "sast": 0.0,
    "sbom": 0.0,
}


@dataclass(frozen=True, slots=True)
class RiskContext:
    severity: str
    category: str = "sast"
    cvss_score: float | None = None
    epss_score: float | None = None
    is_kev: bool = False
    exposure: str = "internal"
    criticality: str = "medium"
    reachability: str = "unknown"


@dataclass(frozen=True, slots=True)
class RiskScoreResult:
    score: float
    breakdown: dict[str, float]


def calculate_risk_score(ctx: RiskContext) -> RiskScoreResult:
    """Compute a deterministic contextual risk score between 0.0 and 100.0."""
    sev_base = _SEVERITY_BASE.get(ctx.severity.lower(), 10.0)
    cvss_base = (ctx.cvss_score * 8.0) if ctx.cvss_score is not None else 0.0
    base = max(sev_base, cvss_base)

    breakdown: dict[str, float] = {"base": round(base, 1)}
    total = base

    if ctx.is_kev:
        breakdown["kev"] = 20.0
        total += 20.0

    if ctx.epss_score is not None and ctx.epss_score > 0:
        epss_clamped = min(max(ctx.epss_score, 0.0), 1.0)
        epss_pts = round(epss_clamped * 15.0, 1)
        breakdown["epss"] = epss_pts
        total += epss_pts

    exp_pts = _EXPOSURE_DELTA.get(ctx.exposure.lower(), 0.0)
    if exp_pts:
        breakdown["exposure"] = exp_pts
        total += exp_pts

    crit_pts = _CRITICALITY_DELTA.get(ctx.criticality.lower(), 0.0)
    if crit_pts:
        breakdown["criticality"] = crit_pts
        total += crit_pts

    reach_pts = _REACHABILITY_DELTA.get(ctx.reachability.lower(), 0.0)
    if reach_pts:
        breakdown["reachability"] = reach_pts
        total += reach_pts

    cat_pts = _CATEGORY_DELTA.get(ctx.category.lower(), 0.0)
    if cat_pts:
        breakdown["category"] = cat_pts
        total += cat_pts

    clamped = round(min(max(total, 0.0), 100.0), 1)
    return RiskScoreResult(score=clamped, breakdown=breakdown)
