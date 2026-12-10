# syntax=docker/dockerfile:1

FROM ghcr.io/astral-sh/uv:0.13.13 AS uv

# --- Builder: resolve and install the locked production dependencies ---
FROM python:3.13-slim AS builder

COPY --from=uv /uv /bin/uv

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never

WORKDIR /app

# Dependencies first, so this layer is cached until uv.lock changes.
RUN --mount=type=cache,target=/root/.cache/uv \
    --mount=type=bind,source=uv.lock,target=uv.lock \
    --mount=type=bind,source=pyproject.toml,target=pyproject.toml \
    uv sync --locked --no-dev --no-install-project

COPY pyproject.toml uv.lock README.md ./
COPY src ./src
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-dev --no-editable

# --- Runtime: only the interpreter and the virtual environment ---
FROM python:3.13-slim AS runtime

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH="/app/.venv/bin:$PATH" \
    SUPPLY_SHIELD_ENVIRONMENT=production

RUN groupadd --system --gid 1001 app \
    && useradd --system --uid 1001 --gid app --no-create-home app

WORKDIR /app
COPY --from=builder --chown=app:app /app/.venv /app/.venv
# Popular package lists and allowlist for the typosquatting detector (D4-4).
# Owned by root so the app user can read them but never rewrite them.
COPY data/popular ./data/popular
COPY data/typosquatting ./data/typosquatting
# Database migrations (D5-5): `alembic upgrade head` runs from this image, as the
# one-shot "migrate" service in docker compose or as a deploy step. Also read-only.
COPY alembic.ini ./
COPY migrations ./migrations

RUN mkdir -p /var/lib/supply-shield/artifacts && chown app:app /var/lib/supply-shield/artifacts

USER app
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2)"]

CMD ["uvicorn", "supply_shield.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
