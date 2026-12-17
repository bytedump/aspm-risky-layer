#!/usr/bin/env sh
set -eu

echo "[aspm-risky-layer] Running Alembic database migrations..."
alembic upgrade head

echo "[aspm-risky-layer] Starting Uvicorn ASGI server..."
exec uvicorn app.main:app --host "${APP_HOST:-0.0.0.0}" --port "${APP_PORT:-8000}"
