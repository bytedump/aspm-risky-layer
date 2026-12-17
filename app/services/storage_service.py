import os
import shutil
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.models.entities import Finding, GitEvent, RetentionSetting, Scan


def get_or_create_retention_setting(db: Session, settings: Settings) -> RetentionSetting:
    row = db.scalar(select(RetentionSetting).order_by(RetentionSetting.id.asc()))
    if row is None:
        row = RetentionSetting(
            raw_payload_retention_days=settings.default_raw_retention_days,
            auto_purge_enabled=settings.default_auto_purge_enabled,
            disk_alert_threshold_percent=settings.disk_alert_threshold_percent,
            db_alert_threshold_mb=settings.db_alert_threshold_mb,
        )
        db.add(row)
        db.commit()
        db.refresh(row)
    return row


def _measure_database_size_mb(db: Session) -> float:
    bind = db.get_bind()
    dialect = bind.dialect.name if bind is not None else ""
    if dialect == "postgresql":
        size_bytes = db.scalar(text("SELECT pg_database_size(current_database())"))
        return round(float(size_bytes or 0) / (1024 * 1024), 2)
    if dialect == "sqlite" and bind is not None:
        db_file = bind.engine.url.database
        if db_file and db_file != ":memory:" and os.path.exists(db_file):
            return round(os.path.getsize(db_file) / (1024 * 1024), 2)
    # Fallback estimate from stored raw payloads
    raw_bytes = db.scalar(select(func.coalesce(func.sum(Scan.raw_payload_bytes), 0))) or 0
    return round(float(raw_bytes) / (1024 * 1024), 3)


def get_storage_health(db: Session, settings: Settings) -> dict[str, Any]:
    """Return DB size, disk usage, raw payload footprint, and threshold alerts."""
    cfg = get_or_create_retention_setting(db, settings)
    usage = shutil.disk_usage(".")
    disk_total_gb = round(usage.total / (1024**3), 2)
    disk_free_gb = round(usage.free / (1024**3), 2)
    disk_used_percent = round((usage.used / usage.total) * 100.0, 1) if usage.total else 0.0

    db_size_mb = _measure_database_size_mb(db)
    total_scans = db.scalar(select(func.count(Scan.id))) or 0
    scans_with_raw = (
        db.scalar(select(func.count(Scan.id)).where(Scan.raw_payload.is_not(None))) or 0
    )
    raw_bytes = (
        db.scalar(
            select(func.coalesce(func.sum(Scan.raw_payload_bytes), 0)).where(
                Scan.raw_payload.is_not(None)
            )
        )
        or 0
    )
    total_findings = db.scalar(select(func.count(Finding.id))) or 0
    total_git_events = db.scalar(select(func.count(GitEvent.id))) or 0

    alerts: list[str] = []
    if disk_used_percent >= cfg.disk_alert_threshold_percent:
        alerts.append(
            f"Disk usage at {disk_used_percent}% (threshold: {cfg.disk_alert_threshold_percent}%). "
            "Consider purging old raw scan payloads or expanding storage."
        )
    if db_size_mb >= cfg.db_alert_threshold_mb:
        alerts.append(
            f"Database size at {db_size_mb} MB (threshold: {cfg.db_alert_threshold_mb} MB)."
        )

    bind = db.get_bind()
    return {
        "db_dialect": bind.dialect.name if bind is not None else "unknown",
        "db_size_mb": db_size_mb,
        "db_alert_threshold_mb": cfg.db_alert_threshold_mb,
        "disk_total_gb": disk_total_gb,
        "disk_free_gb": disk_free_gb,
        "disk_used_percent": disk_used_percent,
        "disk_alert_threshold_percent": cfg.disk_alert_threshold_percent,
        "total_scans": total_scans,
        "scans_with_raw_payload": scans_with_raw,
        "raw_payload_mb": round(float(raw_bytes) / (1024 * 1024), 3),
        "total_findings": total_findings,
        "total_git_events": total_git_events,
        "retention_days": cfg.raw_payload_retention_days,
        "auto_purge_enabled": cfg.auto_purge_enabled,
        "last_purge_at": cfg.last_purge_at.isoformat() if cfg.last_purge_at else None,
        "last_purged_scans_count": cfg.last_purged_scans_count,
        "status": "warning" if alerts else "healthy",
        "alerts": alerts,
    }


def purge_expired_raw_payloads(
    db: Session,
    *,
    retention_days: int | None = None,
    settings: Settings | None = None,
) -> int:
    """Purge raw SARIF/JSON payloads from scans older than retention_days while keeping findings."""
    cfg = get_or_create_retention_setting(db, settings or Settings())
    days = retention_days if retention_days is not None else cfg.raw_payload_retention_days
    cutoff = datetime.now(UTC) - timedelta(days=days)

    scans = list(
        db.scalars(
            select(Scan).where(
                Scan.raw_payload.is_not(None),
                Scan.completed_at < cutoff,
            )
        )
    )
    now = datetime.now(UTC)
    for scan in scans:
        scan.raw_payload = None
        scan.raw_payload_bytes = 0
        scan.raw_purged_at = now

    cfg.last_purge_at = now
    cfg.last_purged_scans_count = len(scans)
    db.commit()
    return len(scans)
