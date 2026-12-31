# ADR-011: Authentication - Session Tokens for Authenticated Requests

## Status
Accepted. Amended during implementation: a login cleans up the expired sessions of its own user (G2) instead of those of every user (G1); the uniform failures constraint gives its own reason instead of relying on ADR-009; the risk of serialized logins and rotations is added, as both reserve the user row; the Authentication Key is discarded once the outcome of its request is known, not once it is sent. Amended by **ADR-014**: the API runs one worker process, not several, which does not change the choice of the session store; a stolen token allows online guesses, but not offline ones.

## Context
ADR-006 states that the Authentication Key is sent to the server "to generate session tokens", but no ADR defines what a session token is. Today the login endpoint verifies the Authentication Key (ADR-010) and returns only the user id. Nothing ties a later request to that login:
* `PUT /users/me/credentials` takes the `user_id` in the request body. The "me" in the path is not bound to any session: the caller states who they are.
* The vault endpoints (future work) will need to know which user is calling on every request. Sending the Authentication Key with each of them is not an option: the client discards it once the outcome of the request that uses it is known (Cryptographic Specification §4.3), and every extra transmission widens the exposure described in ADR-010 (live impersonation): whoever observes the key can impersonate the user and test master password guesses offline against it.

The server therefore needs to issue, at login, a credential that proves "this caller authenticated as user X", and to verify it on every authenticated request.

The client keeps the Encryption Key in memory only. After a page reload it can no longer decrypt the vault, and the user must type the master password again, which is all a new login needs. A session that outlives the page therefore does not spare the user from typing the master password.

Constraints that apply to every option:
* **Zero knowledge (ADR-001, refined by ADR-010)**: the token carries no key material and nothing derived from the master password. It authorizes API calls only; it can never decrypt a vault, nor be used to test master password guesses offline.
* **Uniform failures**: every rejected token gets the same response. The client reacts to any rejection the same way, by logging in again, so telling the causes apart would help no client and would only tell whoever holds a token whether it was ever valid.
* **No external identity provider** (issue #6).
* **Vetted libraries only** (project rule): no hand-written token format, signature or parsing.
* **Secrets out of logs and exceptions**: a token is a bearer credential and is treated like the Authentication Key.
* **Clean Architecture (ADR-002)**: issuance, verification and revocation sit behind application ports, implemented in infrastructure.

## Considered Options

### A. Token model
1. **Stateless signed token (JWT, RFC 7519)**: the server signs the claims (`sub`, `exp`, ...) and verifies the signature on each request.
   * Pros: no lookup to verify a token; a widespread standard; other services holding the verification key can verify it too.
   * Cons: a token stays valid until it expires, so revocation needs extra state; the payload is readable by whoever holds the token, including logs and proxies; correct use depends on pinning the algorithm and validating every claim (RFC 8725); needs a JWT library and a signing key.
   * Signing algorithm: **HS256** (HMAC-SHA256) uses one secret key to sign and verify, so whoever can verify can also forge; **EdDSA** (Ed25519) or **ES256** sign with a private key and verify with a public one, so third parties can verify without being able to sign, at the cost of a key pair to manage and the `cryptography` package.
2. **Opaque server-side session**: the server returns a random token and stores only its hash, with the user id and the timestamps that define its expiry.
   * Pros: revocation (logout, credential rotation) is a delete and takes effect at once; the token reveals nothing; needs no library and no signing key.
   * Cons: one lookup on every authenticated request; a table, a migration and the cleanup of expired rows; several services verifying sessions must share the store.
3. **Short-lived JWT plus refresh token with reuse detection**: the access token (option 1) lives a few minutes; a long-lived opaque refresh token (option 2), rotated at every use, renews it, and the reuse of a spent refresh token revokes its whole chain.
   * Pros: no lookup to verify the access token; sessions last for days without new logins; revocation at refresh time; a stolen refresh token is detected when both the thief and the user use it.
   * Cons: two mechanisms and a refresh endpoint; a revoked session keeps a valid access token until it expires; the client stores a long-lived secret; concurrent refreshes look like reuse unless a tolerance window is added; the theft goes undetected while the user is inactive.

### B. Session store (option A2)
1. **PostgreSQL**:
   * Pros: already deployed; sessions can be revoked in the same transaction as the credential rotation that invalidates them; sessions survive restarts of the API.
   * Cons: no native expiry, so expiry is checked against timestamps and expired rows need an explicit cleanup; higher latency than an in-memory store; adds load to the main database.
2. **Redis**:
   * Pros: native key expiry, so no cleanup; lower latency; keeps the load off the main database.
   * Cons: a new service in the stack, a client dependency and its configuration; revocation cannot share a transaction with the credential rotation; durability depends on its persistence settings.
3. **Memory of the API process**:
   * Pros: no infrastructure; sessions disappear when the process stops.
   * Cons: several workers would share no memory, so a session created by one would be unknown to the others; every restart or deployment logs everyone out.

### C. Expiry
The two limits complement each other; the question is their values.
* **Idle timeout**: the session expires after a period without requests; each request extends it. A shorter timeout closes abandoned sessions sooner and asks for more logins.
* **Absolute lifetime**: the session expires at a fixed time after login, however active it is. It caps how long a stolen token can be kept alive by sending requests before each idle timeout. A shorter lifetime narrows that window and interrupts users who are still working.

### D. Token rotation
1. **None**: the token stays the same for the whole session.
   * Pros: simple; parallel requests and retries need no special handling.
   * Cons: a stolen token stays usable until the session expires or is revoked, and its theft is not detected.
2. **At every request, with reuse detection**: each response carries a new token, and the reuse of a spent one revokes the session.
   * Pros: detects a theft as soon as the thief and the user both use the token; a stolen token soon becomes useless.
   * Cons: parallel requests and retries after a lost response look like reuse and log the user out, unless a tolerance window is added; a write on every request.
3. **Periodic**: a new token every few minutes, with reuse detection.
   * Pros: bounds how long a stolen token stays usable; fewer writes than option 2.
   * Cons: the failure modes of option 2, less often; the client must handle the token changing mid-session.

### E. Sessions at credential rotation
1. **Revoke every session of the user**, including the one that performed the rotation.
   * Pros: every device must prove the new credentials, the one that rotated included.
   * Cons: the client logs in again right after the rotation.
2. **Revoke every session except the current one.**
   * Pros: the user carries on without a new login.
   * Cons: if the current session is the compromised one, it survives the rotation.

### F. Logout
1. **Current session only.**
   * Pros: one simple operation; sessions on other devices are not affected.
   * Cons: sessions on other devices cannot be ended from this one; they last until they expire or log out.
2. **Current session, plus an endpoint that revokes every session of the user** ("log out everywhere").
   * Pros: a session on a lost device can be ended remotely.
   * Cons: a second endpoint, which overlaps with credential rotation if that revokes every session.

### G. Cleanup of expired sessions
Expired sessions are rejected whether or not their rows still exist, so cleanup affects storage only, never security.
1. **At login, for every user**: each login deletes every expired session in the table.
   * Pros: no scheduler; no expired row remains once anyone logs in.
   * Cons: a login does work unrelated to its caller; the expiry rule must be restated as a query over the whole table; a failure of that work must not fail the login, so it needs its own transaction and error handling.
2. **At login, for the user**: the login deletes the expired sessions of the user who logs in.
   * Pros: no scheduler; the work is bounded to a few rows of the caller and fits in the login transaction; the sessions can be loaded and judged by the domain's expiry rule, so the rule is not restated as a query.
   * Cons: the rows of users who never log in again remain until the user is deleted.
3. **Lazily, at verification**: a request presenting an expired token deletes its row.
   * Pros: no extra work in other flows.
   * Cons: sessions never presented again remain forever.
4. **Periodic job**: removes every expired row on a schedule.
   * Pros: independent of traffic; no work on the request path.
   * Cons: needs a scheduler (a database extension or a separate worker) that the stack does not have.

### H. Transport
1. **`Authorization: Bearer` header (RFC 6750)**: the client attaches the token to each request.
   * Pros: the browser never attaches it on its own, so there is no CSRF exposure; the client can keep it in memory only, so it is lost on page reload; works for any client (web, browser extension, mobile, CLI); simple CORS.
   * Cons: a token in JavaScript memory can be read by injected script (XSS); the client must attach it explicitly.
2. **`HttpOnly` cookie**: the server sets the token as a cookie, which the browser sends with every request to the API.
   * Pros: JavaScript cannot read the token, so an XSS cannot exfiltrate it, although it can still send requests from the page; the browser attaches it without client code.
   * Cons: needs CSRF protection (`SameSite`, origin checks); needs credentialed CORS and a domain setup shared by client and API; survives page reloads; awkward for non-browser clients.

## Decision
- **Opaque server-side sessions** (A2). After a reload the user types the master password again anyway (see Context), so the long sessions of option A3 bring nothing. The stateless verification of A1 and A3 saves a lookup on requests that will query the database for vault data anyway, while it costs a library, a signing key, readable claims and, for revocation, extra state. A2 revokes at once, reveals nothing and needs neither a library nor a key. Had a signed token been chosen, HS256 would have sufficed: the same service issues and verifies the tokens, and no third party verifies them.
- **PostgreSQL** stores the sessions (B1). It is already deployed, and only it lets credential rotation revoke sessions atomically. At Babylon's scale an indexed lookup is not a bottleneck, so the latency and native expiry of Redis do not justify a new service; the session store sits behind a port, so moving to Redis later touches the infrastructure layer only. Process memory is excluded because every restart would log everyone out, a rotation could not revoke sessions in its transaction, and several workers would not share it.
- The server generates the token from a cryptographically secure random source and stores only a hash of it, never the token itself: a database dump yields nothing that can be replayed, as for the verifier of ADR-010. The token has at least 256 bits of entropy, so the hash needs no pepper, and finding a session by the hash of the presented token is not exposed to timing attacks: the caller cannot choose the hash it makes the server look up.
- **Idle timeout of 15 minutes and absolute lifetime of 4 hours** (C). A password manager is opened for short tasks, so a short idle timeout costs little; 4 hours caps how long a stolen token can be kept alive without cutting off a long working session.
- **No token rotation** (D1). The idle timeout and the absolute lifetime already bound a stolen token. Rotation would log users out on parallel requests and retries, and a tolerance window would bring back the complexity that opaque sessions avoid.
- **Credential rotation revokes every session of the user** (E1), in the same transaction. A rotation often follows a suspected compromise, and the current session may be the compromised one. The cost is one login right after the rotation.
- **Logout revokes the current session only** (F1). Sessions on other devices end within the expiry limits, and credential rotation revokes all of them when a device is lost, so a separate "log out everywhere" endpoint would duplicate it.
- **A login deletes the expired sessions of its own user** (G2), in the login transaction. Cleanup saves storage only, so it should cost little: G2 needs no scheduler, touches only the caller's rows and keeps the expiry rule in the domain. Running in the login transaction adds no failure mode, since the login writes to the same database anyway. The rows left by users who never log in again do not justify, for a PoC, the global deletion of G1 or a scheduler (G4); a global cleanup is left to a separate decision, if those rows ever matter.
- **`Authorization: Bearer` header** (H1). The client keeps the token in memory only, never in persistent browser storage or a cookie, so it is lost on page reload together with the Encryption Key. The advantage of the cookie, a token that script cannot read, protects little here: an XSS in the client can already read the decrypted vault in the same memory and send requests from the page, so the defense belongs to the client (for example a strict Content Security Policy). The header avoids CSRF and works for every kind of client.

The token length, the hash, the lifetimes and the API fields are fixed in the Cryptographic Specification (§5.3, version 2), as for ADR-009 and ADR-010.

## Consequences
### Positive
* **Bound identity**: authenticated endpoints take the user from the session, not from the request body. `PUT /users/me/credentials` drops its `user_id` field.
* **Fewer Authentication Key transmissions**: the key crosses the network at login, registration and rotation only, never on vault requests.
* **Immediate revocation**: logout and credential rotation take effect on the next request.
* **Nothing to read or forge**: the token carries no information, and a database dump holds only hashes.
* **No new dependency and no new service**: the standard library and the existing database are enough.

### Negative / Risks
* **A lookup on every authenticated request**, and a write to extend the idle timeout, which may be skipped for a request less than a minute after the last recorded one, at the cost of that much precision on the timeout (Cryptographic Specification §5.3).
* **New table and migration.**
* **Stale rows**: the expired sessions of a user stay in the table until that user's next login, and for as long as the user exists if they never log in again. They are rejected regardless, so this costs storage only.
* **Stolen token**: whoever holds a valid token acts as the user toward the API until the session expires (at most 4 hours after login) or is revoked. It never grants access to vault plaintext (ADR-001, ADR-006). Whoever also knows the username can test guesses online through a credential rotation, within the limit of ADR-014.
* **Token readable by an XSS**: accepted, for the reasons given in the Decision.
* **Orphan sessions**: the server cannot tell that a page was reloaded or closed, so the abandoned session stays valid until its idle timeout.
* **Frequent logins**: users type the master password again after every reload and every timeout. This is intended for a password manager.
* **Breaking API change**: the login response and the credential rotation request change shape. Acceptable while no client exists.
* **Serialized logins and rotations**: logins and credential rotations of the same user are serialized, as each reserves the user row for its transaction, so concurrent logins of one user, failed attempts included, may wait for each other. Negligible at the scale of a PoC; the limit per address of ADR-014 bounds the login attempts of a single source.
* **Logging discipline**: the token and the header that carries it must be kept out of logs, exception messages and tracebacks, like the Authentication Key.
