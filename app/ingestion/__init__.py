"""Scanner report ingestion, normalization, and deduplication."""

from app.ingestion.fingerprint import compute_fingerprint, normalize_path
from app.ingestion.normalized import NormalizedFinding
from app.ingestion.parsers import ParseError, parse_scanner_report

__all__ = [
    "NormalizedFinding",
    "ParseError",
    "compute_fingerprint",
    "normalize_path",
    "parse_scanner_report",
]
