# ADR-011: Authentication - Session Tokens for Authenticated Requests

## Status
Proposed. Draft for discussion: the options are listed, no decision has been taken yet.

## Context
ADR-006 states that the Authentication Key is sent to the server "to generate session tokens", but no ADR defines what a session token is. Today the login endpoint verifies the Authentication Key (ADR-010) and returns only the user id. Nothing ties a later request to that login:
* `PUT /users/me/credentials` takes the `user_id` in the request body. The "me" in the path is not bound to any session: the caller states who they are.
* The vault endpoints (future work) will need to know which user is calling on every request. Sending the Authentication Key with each of them is not an option: the client discards it once the request that uses it is sent (Cryptographic Specification §4.3), and every extra transmission widens the exposure described in ADR-010 (live impersonation): whoever observes the key can impersonate the user and test master password guesses offline against it.

The server therefore needs to issue, at login, a credential that proves "this caller authenticated as user X", and to verify it on every authenticated request.

Constraints that apply to every option:
* **Zero knowledge (ADR-001, refined by ADR-010)**: the token carries no key material and nothing derived from the master password. It authorizes API calls only; it can never decrypt a vault, nor be used to test master password guesses.
* **Uniform failures (ADR-009)**: a rejected token gives no hint about whether the user it names exists.
* **No external identity provider** (issue #6).
* **Vetted libraries only** (project rule): no hand-written token format, signature or parsing.
* **New dependencies need explicit approval** (project rule).
* **Secrets out of logs and exceptions**: a token is a bearer credential and is treated like the Authentication Key.
* **Clean Architecture (ADR-002)**: issuance and verification sit behind application ports, implemented in infrastructure.

The questions below are independent enough to be discussed one at a time, but some answers constrain others (for example, opaque tokens make the algorithm and library questions moot).

## Considered Options

### A. Token model
1. **Stateless signed token (JWT, RFC 7519)**: the server signs the claims (`sub`, `exp`, ...) and verifies the signature on each request, without a database lookup. Widely understood and well supported. A token stays valid until it expires: revocation needs extra state (see E). The payload is readable by whoever holds the token (signed, not encrypted).
2. **Opaque server-side session**: the server returns a random token (`secrets.token_urlsafe`) and stores only its SHA-256 in a `sessions` table with the user id and the expiry. Every request costs one indexed lookup. Revocation (logout, credential rotation) is a delete. Needs no new dependency, but needs a table, a migration and a cleanup of expired rows.
3. **PASETO**: a signed or encrypted token format designed to avoid JWT's algorithm agility. Same stateless trade-offs as option 1. Less widespread, Python libraries are less mature, and it is not an IETF standard.
4. **Hybrid**: a short-lived stateless access token (option 1) plus a long-lived opaque refresh token (option 2) used only to obtain new access tokens. Cheap verification on every request and revocation at refresh time, at the cost of two mechanisms and a refresh endpoint.

### B. Signing algorithm (options A1, A4)
1. **HS256 (HMAC-SHA256, shared secret)**: one server both issues and verifies, so a symmetric key is enough. Same primitive and secret-handling pattern as the existing peppers. Anyone holding the key can also forge tokens.
2. **EdDSA (Ed25519, RFC 8037) or ES256**: only the private key can sign; the public key can be published for third parties to verify. Babylon has no third-party verifier today. Requires the `cryptography` package in addition to the JWT library.

Whatever the algorithm, the verifier accepts exactly one, fixed in code, and rejects `alg: none` and any other value in the header (RFC 8725 §3.1).

### C. Library (options A1, A3, A4)
1. **PyJWT**: small, focused on JWT, supports HS256 without extra packages and EdDSA/ES256 with `cryptography`.
2. **joserfc** (or Authlib, from the same authors): covers the whole JOSE family (JWS, JWE, JWK). More than this use case needs.
3. **No library**: only possible with option A2, which needs nothing beyond `secrets` and `hashlib`. Implementing JWS by hand is excluded by the vetted-libraries rule.

### D. Lifetime and renewal
1. **Short-lived access token only** (for example 15 minutes): on expiry the user logs in again, which means typing the master password, because the client does not keep the Authentication Key. Simple; acts like an automatic vault lock.
2. **Access token plus refresh token** (option A4): sessions last longer without re-entering the master password, but a long-lived credential must be stored by the client and revoked by the server.
3. **Sliding expiry** (each request extends the session): natural with option A2, awkward with stateless tokens.

### E. Revocation (logout, credential rotation)
A password manager rotates credentials precisely when it suspects a compromise, so the question is whether tokens issued before the rotation keep working.
1. **None**: tokens stay valid until they expire; the risk is bounded by a short lifetime. Today the only authenticated endpoint (credential rotation) also requires the current Authentication Key, so a stolen token alone achieves nothing there. The risk grows once vault endpoints exist.
2. **Credential epoch**: the token records when it was issued (`iat`) or a credential generation number; the server rejects tokens older than the user's last rotation. Needs one lookup of the user on every authenticated request. Two variants:
   * a dedicated column (a rotation timestamp or counter), changed only by credential rotation;
   * the existing aggregate `version`, which today only credential rotation increments. It needs no schema change, but ties token validity to optimistic locking: any future change to the user would also invalidate its tokens.
3. **Denylist by token id (`jti`)**: revoked ids are stored until their expiry. Needs storage and a lookup on every request: most of the cost of option A2 while keeping the complexity of option A1.
4. **Inherent** with option A2: delete the session rows.

### F. Transport
1. **`Authorization: Bearer` header (RFC 6750)**: explicit, not sent automatically by the browser, so no CSRF exposure. The client keeps the token in JavaScript memory, where an XSS can read it. For a password manager an XSS is already fatal, since it can read the decrypted vault in the same memory.
2. **`HttpOnly` cookie**: out of reach of JavaScript, but sent automatically, so it needs CSRF protection (`SameSite`, origin checks). The client stack is not chosen yet.

### G. Token content and secret (options A1, A3, A4)
* **Claims**: `sub` (user id), `exp`, `iat`; `iss` and `aud` to bind the token to this API; `jti` only if option E3 is chosen. No other user data.
* **Signing secret**: a new server secret (for example `ACCESS_TOKEN_KEY`), at least 32 characters from a cryptographically secure random source, read from the environment, generated independently of `username_pepper`, `auth_pepper` and `fallback_salt_key`, following the rules of Cryptographic Specification §6. Unlike the peppers, rotating or losing it does not lock anyone out: it only invalidates outstanding tokens, and users log in again.

## Decision
Pending. To be settled in discussion, in this order:
1. Token model (A).
2. If stateless: algorithm (B) and library (C), the latter subject to dependency approval.
3. Lifetime and renewal (D).
4. Revocation (E), and whether it is needed now or deferred to the vault ADR.
5. Transport (F), possibly deferred until the client stack is chosen.

Once decided, the exact token format, claims, lifetime and secret move to the Cryptographic Specification (new section, version 2), as for ADR-009 and ADR-010.

## Consequences
To be completed once the decision is taken. Consequences shared by every option:

### Positive
* **Bound identity**: authenticated endpoints take the user from the token, not from the request body. `PUT /users/me/credentials` drops its `user_id` field.
* **Fewer Authentication Key transmissions**: the key crosses the network at login, registration and rotation only, never on vault requests.

### Negative / Risks
* **New bearer credential**: whoever holds a valid token acts as the user toward the API until it expires or is revoked. It never grants access to vault plaintext (ADR-001, ADR-006).
* **Breaking API change**: the login response and the credential rotation request change shape. Acceptable while no client exists.
* **Logging discipline**: the `Authorization` header and the token must be kept out of logs, exception messages and tracebacks, like the Authentication Key.
