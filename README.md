# 🔐 Babylon

A zero-knowledge password manager.

This repository serves as a personal sandbox to explore client-side cryptography, strict separation of concerns through clean architecture, and modern backend architectures.

## 🎯 Project Goals
- Implement a secure, true zero-knowledge security model.
- Enforce strict decoupling between the cryptographic client and the storage backend.
- Establish a clean, testable, and production-ready codebase.

## 🏗️ Monorepo Structure
The codebase is organized as a monorepo to manage both the backend API and the frontend application in a single unified workflow.

- `/api`: The backend service (FastAPI). Responsible solely for storing and serving encrypted payloads with zero knowledge of the keys.
- `/client`: The client: a shared core in Rust and a terminal interface in Python ([ADR-013](docs/adr/ADR-013-adoption-of-client-stack.md)). Responsible for user interactions and all client-side cryptographic operations. The packages are set up, but there is no user feature yet.
- `/docs`: Project documentation, including Architecture Decision Records (ADRs), the [cryptographic specification](docs/cryptographic-specification.md) and, for client authors, the [HTTP contract](docs/http-contract.md) and the [test vectors](docs/test-vectors.md).

## 🚦 Quickstart
Requires Docker with Compose v2.

1. Create the two environment files from their templates:
   ```sh
   cp .env.example .env           # Postgres credentials, read by Docker Compose
   cp api/.env.example api/.env   # API settings
   ```
2. Fill in the empty values (`POSTGRES_PASSWORD`, `FALLBACK_SALT_KEY`, `AUTH_PEPPER`, `USERNAME_PEPPER`). Generate each one separately with:
   ```sh
   python -c "import secrets; print(secrets.token_urlsafe(32))"
   ```
   Compose and the API both refuse to start while a required value is missing.
3. Start the stack:
   ```sh
   docker compose up --build
   ```
   Compose starts Postgres, applies the migrations, then starts the API behind Caddy. The API is served at http://localhost, with interactive docs at http://localhost/docs.

Postgres reads its credentials only when its volume is first created. To apply new ones, recreate the volume with `docker compose down -v`, which deletes the stored data.

For backend development and tests, see [`api/README.md`](api/README.md). To build and test the client, see [`client/README.md`](client/README.md).

## ⚠️ Security Disclaimer & Liability

**Babylon is a personal educational project and a Proof of Concept (PoC). It is NOT intended for production use.**

While this project aims to explore modern zero-knowledge architectures and client-side cryptography, it remains a developer sandbox, build with the only purpose of personal development. Please be aware of the following:

- **No Security Audits:** The codebase, architectural choices, and cryptographic implementations have not been reviewed by security professionals.
- **Experimental Code:** The encryption logic may contain critical flaws, weak entropy handling, or vulnerabilities.
- **Risk of Data Loss:** Breaking changes will occur frequently. Database schemas and key derivation methods may change without backward compatibility.

**DO NOT use Babylon to store actual personal passwords, financial data, or production secrets.** You use this software entirely at your own risk. The author assumes no liability for any data loss, security breaches, or compromised credentials resulting from the use of this repository.

## 📄 License

Distributed under the MIT License. See the `LICENSE` file in the root directory for more information.
