############# Stage 1: Builder
FROM python:3.14-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

# uv installation
COPY --from=ghcr.io/astral-sh/uv:0.14.0 /uv /uvx /bin/

WORKDIR /app

COPY pyproject.toml uv.lock .python-version ./

RUN uv sync --frozen --no-cache --no-install-project --no-dev

############# Stage 2: Runtime
FROM python:3.14-slim

WORKDIR /app

COPY --from=builder /app/.venv /app/.venv
ENV PATH="/app/.venv/bin:$PATH"
# babylon is not installed as a package (the project has no build backend):
# it is imported from source, as pytest and mypy already do.
ENV PYTHONPATH=/app/src

# Only what the API and the migrator run: local files in the build context
# (tests, notes, tool caches) stay out of the image.
COPY alembic.ini ./
COPY migrations ./migrations
COPY src ./src

# Create non-root user
RUN useradd -m appuser && chown -R appuser:appuser /app
USER appuser

# Startup
# One worker: each would count the rate limits on its own.
# No WebSockets: the API has none, and their handshakes would escape the rate limits.
CMD ["granian", "--interface", "asgi", "--host", "0.0.0.0", "--port", "8000", \
     "--workers", "1", "--no-ws", "--factory", "babylon.main:create_app_behind_proxy"]
