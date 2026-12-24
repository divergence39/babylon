# ADR-007: Adoption of Testcontainers and Polyfactory for Integration Testing

## Status
Accepted. Amended: Polyfactory is replaced by plain builders. Every field of its factory had a fixed value, so the library generated nothing.

## Context
To ensure the reliability of the persistence layer, integration tests must execute against a real PostgreSQL instance. The initial approach was for the test suite to orchestrate an ephemeral database by invoking docker-compose via Python's subprocess module. While functional, this approach proved brittle: it lacked programmatic control over the container lifecycle, relied on static port bindings (which can cause collisions in parallel CI pipelines), and made error handling difficult. Furthermore, test data was assembled by hand in each test, duplicating valid values and breaking whenever a domain entity signature changed. A robust, programmatic approach to both infrastructure orchestration and data mocking is required.

## Considered Options
### Container Orchestration
1. **subprocess + docker-compose**: The original approach. Simple to conceptualize but brittle, prone to zombie containers, and difficult to debug if the Docker daemon fails to respond.
2. **pytest-docker**: A pytest plugin that wraps docker-compose. It improves lifecycle management but still relies on external YAML files and static port bindings, limiting parallel execution capabilities.
3. **testcontainers-python**: A library that provides programmatic, API-driven control over Docker containers directly within Python. It dynamically binds ports and handles automatic teardown.

### Test Data Generation
1. **Hardcoded Fixtures**: Easy to set up initially, but does not scale. Edge cases (like varying string lengths) are rarely tested, and it requires high maintenance when domain entity signatures change.
2. **Faker + Manual Instantiation**: Utilizing the Faker library to generate random data, but manually mapping it to the User entity and its Value Objects. Requires significant boilerplate in the test files.
3. **polyfactory**: A modern data mocking factory that can automatically inspect Python type hints (including complex Dataclasses or Pydantic models) to generate fully populated, randomized objects with minimal configuration.
4. **Plain Builders**: One class per entity whose `build` method calls the entity with valid defaults. No dependency, and the type checker verifies every argument; each field must be written by hand.

## Decision
The solution chosen is to adopt Testcontainers for database orchestration and plain builders for test data generation in babylon integration test suite.
- testcontainers.postgres.PostgresContainer will replace docker-compose in the conftest.py setup, spinning up an ephemeral database and exposing a dynamically generated DATABASE_URL to the test suite.
- `UserFactory` and `SessionFactory` build the domain entities and their nested Value Objects from a single set of valid, fixed defaults, which each test overrides only where it matters. The one exception is the token hash of a session, which is random so that two sessions never collide.
- Randomized generation is deliberately not used for anything else. Tests must be deterministic, so a failure can be reproduced, and the Value Objects accept only strict formats (fixed-length Base64, bounded KDF parameters) that random strings would almost never satisfy. Edge cases are covered by explicit unit tests on each Value Object instead.

## Consequences
### Positive
* **Total Isolation & Parallelization**: Dynamic port binding means multiple test suites or CI runners can operate simultaneously on the same host without port conflicts.
* **Resilience**: Testcontainers guarantees container teardown even if the Python test process crashes, preventing resource leaks (zombie containers).
* **Single Source of Valid Data**: valid test values live in one place, so a change to an entity signature or a validation rule is fixed once, not in every test.
* **Reproducibility**: fixed defaults give every run the same data, so a failing test fails the same way on every machine and in CI.

### Negative / Risks
* **Dependency Overhead**: Introduces an additional heavy dependency (testcontainers) to the dev dependency tree.
* **No Fuzzing**: fixed defaults do not explore unexpected inputs; that coverage depends on the explicit Value Object tests.
* **Manual Upkeep**: a new field of an entity must be added to its builder by hand. The type checker reports the omission.
