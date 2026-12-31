# ⚙️ Babylon API

The backend engine for the Babylon strictly zero-knowledge password manager.
Built with **FastAPI** and designed around Clean Architecture principles.

## 🎯 Domain Definition
This service acts exclusively as a blind storage vault. Its sole responsibility is to receive, persist, and serve encrypted payloads. It operates with absolute zero knowledge of:
- The user's master password.
- The derived cryptographic keys.
- The plaintext contents of the stored vaults.

## 🛠️ Tech Stack & Tooling
- **Core Framework:** FastAPI
- **Language:** Python 3.14.3
- *Database & ORM*: PostgreSQL + SQLAlchemy
- *Dependency Management*: uv

## 🚦 Local Development (Bootstrapping)
Requires [uv](https://docs.astral.sh/uv/) and a running Docker daemon for the integration tests. To run the whole stack, see the Quickstart in the [root README](../README.md).

From this folder:

```sh
uv sync                          # Python 3.14 environment with dev dependencies
uv run pytest tests/unit         # fast, no external services
uv run pytest tests/integration  # starts a throwaway Postgres with testcontainers
```

Static analysis, as run in CI:

```sh
uv run ruff check src tests
uv run ruff format --check src tests
uv run mypy src tests
uv run bandit -r src
uv audit --frozen  # known vulnerabilities in the dependencies
```

The audit needs uv 0.14.0 or later: version 0.11.1 succeeds even when it finds vulnerabilities.

Configuration is read from environment variables, or from `.env` in this folder (template: `.env.example`). `DATABASE_URL`, `FALLBACK_SALT_KEY`, `AUTH_PEPPER`, `USERNAME_PEPPER` and `TRUSTED_PROXY_NETWORK` are required; Docker Compose sets `DATABASE_URL` and `TRUSTED_PROXY_NETWORK` itself.
