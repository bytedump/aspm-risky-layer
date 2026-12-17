# syntax=docker/dockerfile:1

FROM python:3.15-slim AS builder

WORKDIR /build
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

COPY pyproject.toml README.md ./
COPY app ./app

RUN python -m venv /opt/venv \
    && /opt/venv/bin/pip install --upgrade pip \
    && /opt/venv/bin/pip install --no-cache-dir .

FROM python:3.15-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH"

RUN groupadd --gid 10001 aspm \
    && useradd --uid 10001 --gid aspm --shell /sbin/nologin --create-home aspm

WORKDIR /app

COPY --from=builder /opt/venv /opt/venv
COPY --chown=aspm:aspm app ./app
COPY --chown=aspm:aspm migrations ./migrations
COPY --chown=aspm:aspm alembic.ini ./alembic.ini
COPY --chown=aspm:aspm scripts/entrypoint.sh ./entrypoint.sh

RUN chmod +x /app/entrypoint.sh

USER aspm

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)" || exit 1

ENTRYPOINT ["/app/entrypoint.sh"]
