# ADR-011: Authentication - Session Tokens for Authenticated Requests

## Status
Accepted.

## Context
ADR-006 states that the Authentication Key is sent to the server "to generate session tokens", but no ADR defines what a session token is. Today the login endpoint verifies the Authentication Key (ADR-010) and returns only the user id. Nothing ties a later request to that login:
* `PUT /users/me/credentials` takes the `user_id` in the request body. The "me" in the path is not bound to any session: the caller states who they are.
* The vault endpoints (future work) will need to know which user is calling on every request. Sending the Authentication Key with each of them is not an option: the client discards it once the request that uses it is sent (Cryptographic Specification §4.3), and every extra transmission widens the exposure described in ADR-010 (live impersonation): whoever observes the key can impersonate the user and test master password guesses offline against it.

The server therefore needs to issue, at login, a credential that proves "this caller authenticated as user X", and to verify it on every authenticated request.

A property of Babylon shapes the choice. The client keeps the Encryption Key in memory only, so after a page reload it can no longer decrypt the vault and the user must type the master password again, which is all a new login needs. A session that outlives the page therefore gives the user nothing: long-lived sessions, and the machinery that keeps them alive, have no use here.

Constraints that apply to every option:
* **Zero knowledge (ADR-001, refined by ADR-010)**: the token carries no key material and nothing derived from the master password. It authorizes API calls only; it can never decrypt a vault, nor be used to test master password guesses.
* **Uniform failures (ADR-009)**: a rejected token gives no hint about whether the user it names exists.
* **No external identity provider** (issue #6).
* **Vetted libraries only** (project rule): no hand-written token format, signature or parsing.
* **New dependencies need explicit approval** (project rule).
* **Secrets out of logs and exceptions**: a token is a bearer credential and is treated like the Authentication Key.
* **Clean Architecture (ADR-002)**: issuance, verification and revocation sit behind application ports, implemented in infrastructure.

## Considered Options

### A. Token model
1. **Stateless signed token (JWT, RFC 7519)**: the server signs the claims (`sub`, `exp`, ...) and verifies the signature on each request, without a database lookup. A token stays valid until it expires, so revocation needs extra state. The payload is readable by whoever holds the token, including logs and proxies. Correct use depends on pinning the algorithm and validating every claim (RFC 8725). Needs a JWT library.
2. **Opaque server-side session**: the server returns a random token and stores only its hash, with the user id and the expiry. Every request costs one indexed lookup. Revocation (logout, credential rotation) is a delete. The token reveals nothing. Needs no new dependency.
3. **Short-lived JWT plus refresh token with reuse detection**: the access token is verified without a lookup; a long-lived opaque refresh token, rotated at every use, renews it, and the reuse of a spent refresh token revokes its whole chain. It keeps sessions alive for days, which Babylon does not need (see Context), at the cost of two mechanisms, a refresh endpoint and a long-lived secret stored by the client.

For options 1 and 3, the signature would be HS256 (HMAC-SHA256): the same service issues and verifies the tokens, so an asymmetric algorithm (EdDSA, ES256), useful only when third parties verify them, is not needed.

### B. Session store (option A2)
1. **PostgreSQL**: already deployed. Sessions are revoked in the same transaction as the credential rotation that invalidates them. Expiry is enforced by comparing timestamps, and expired rows need an explicit cleanup.
2. **Redis**: native key expiry and lower latency, but a new service in the stack, a new client dependency and its configuration. Revocation can no longer share a transaction with the credential rotation. At Babylon's scale, an indexed lookup in PostgreSQL is not a bottleneck.
3. **Memory of the API process**: sessions would die with the process, but the API runs several workers that share no memory, so a session created by one would be unknown to the others.

### C. Expiry
* **Idle timeout**: the session expires after a period without requests; each request extends it.
* **Absolute lifetime**: the session expires at a fixed time after login, however active it is. Without it, an attacker holding a stolen token could keep it alive indefinitely by sending a request before each idle timeout.

### D. Token rotation
1. **None**: the token stays the same for the whole session.
2. **At every request, with reuse detection**: each response carries a new token, and the reuse of a spent one revokes the session. Parallel requests and retries after a lost response look like reuse and log the user out, unless a tolerance window is added.
3. **Periodic**: a new token every few minutes. Same failure modes as option 2, less often.

### E. Sessions at credential rotation
1. **Revoke every session of the user**, including the one that performed the rotation.
2. **Revoke every session except the current one.**

### F. Logout
1. **Current session only.**
2. **Current session, plus an endpoint that revokes every session of the user** ("log out everywhere").

### G. Cleanup of expired sessions
Expired sessions are rejected whether or not their rows still exist, so cleanup affects storage only, never security.
1. **At login**: the login transaction deletes the expired sessions (of the user, or of everyone). Rows of users who never log in again remain until someone else logs in, if the deletion is global.
2. **Lazily, at verification**: a request presenting an expired token deletes its row. Sessions never presented again remain.
3. **Periodic job**: removes every expired row on a schedule, but needs a scheduler that the stack does not have today.

### H. Transport
1. **`Authorization: Bearer` header (RFC 6750)**: the client sends the token explicitly. The browser never attaches it on its own, so there is no CSRF exposure. Kept in JavaScript memory only, it disappears on page reload together with the Encryption Key. Works for any client (web, browser extension, mobile, CLI). An XSS can read it, but an XSS can already read the decrypted vault in the same memory.
2. **`HttpOnly` cookie**: JavaScript cannot read the token, but the browser attaches it to every request to the API, so it needs CSRF protection (`SameSite`, origin checks), credentialed CORS and a domain setup shared by client and API. A cookie also survives page reloads, which the session does not need (see Context). Awkward for non-browser clients.

## Decision
- **Opaque server-side sessions** (A2). JWT (A1) and JWT with refresh tokens (A3) are rejected: they add a library, readable claims or a second mechanism, to obtain stateless verification or long sessions that Babylon does not need.
- **PostgreSQL** stores the sessions (B1).
- The server generates the token from a cryptographically secure random source and stores only a hash of it, never the token itself: a database dump yields nothing that can be replayed, as for the verifier of ADR-010. The token has at least 256 bits of entropy, so the hash needs no pepper, and finding a session by the hash of the presented token is not exposed to timing attacks: the caller cannot choose the hash it makes the server look up.
- **Idle timeout of 15 minutes and absolute lifetime of 4 hours** (C). A password manager is opened for short tasks; the absolute lifetime caps how long a stolen token can be kept alive.
- **No token rotation** (D1).
- **Credential rotation revokes every session of the user** (E1), in the same transaction.
- **Logout revokes the current session only** (F1). Other devices log out on their own or expire.
- **Expired sessions are deleted at login, for every user** (G1). The cleanup is housekeeping, not part of authenticating the caller: it runs after the new session is committed, in its own transaction, and a failure is logged and does not fail the login. The client never sees an error unrelated to its own login.
- **`Authorization: Bearer` header** (H1). The client keeps the token in memory only, never in persistent browser storage or a cookie, so it is lost on page reload together with the Encryption Key.

The token length, the hash, the lifetimes and the API fields are fixed in the Cryptographic Specification (new section, version 2), as for ADR-009 and ADR-010.

## Consequences
### Positive
* **Bound identity**: authenticated endpoints take the user from the session, not from the request body. `PUT /users/me/credentials` drops its `user_id` field.
* **Fewer Authentication Key transmissions**: the key crosses the network at login, registration and rotation only, never on vault requests.
* **Immediate revocation**: logout and credential rotation take effect on the next request.
* **Nothing to read or forge**: the token carries no information, and a database dump holds only hashes.
* **No new dependency and no new service**: the standard library and the existing database are enough.

### Negative / Risks
* **A lookup on every authenticated request**, and a write to extend the idle timeout. The write can be throttled (for example at most once a minute per session), at the cost of that much precision on the timeout.
* **New table and migration.**
* **Stale rows**: expired sessions stay in the table until the next login of any user, and longer if a cleanup fails. They are rejected regardless, so this costs storage only.
* **Stolen token**: whoever holds a valid token acts as the user toward the API until the session expires (at most 4 hours after login) or is revoked. It never grants access to vault plaintext (ADR-001, ADR-006).
* **Token readable by an XSS**: a token kept in JavaScript memory can be read by injected script. This is accepted: an XSS in the client can already read the decrypted vault, so the defense belongs to the client (for example a strict Content Security Policy), not to the transport.
* **Orphan sessions**: the server cannot tell that a page was reloaded or closed, so the abandoned session stays valid until its idle timeout.
* **Frequent logins**: users type the master password again after every reload and every timeout. This is intended for a password manager.
* **Breaking API change**: the login response and the credential rotation request change shape. Acceptable while no client exists.
* **Logging discipline**: the token, and the header or cookie that carries it, must be kept out of logs, exception messages and tracebacks, like the Authentication Key.
