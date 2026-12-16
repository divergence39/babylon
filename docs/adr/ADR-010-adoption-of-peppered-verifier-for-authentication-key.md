# ADR-010: Authentication - Peppered Verifier for the Authentication Key

## Status
Accepted.

## Context
ADR-006 splits the client's Master Key into an Encryption Key, which never leaves the client, and an Authentication Key, which is sent to the server. The server currently stores the value it receives (an Argon2id PHC string built by the client) and authenticates by comparing the incoming value with the stored one.

The stored value is therefore the credential itself. Anyone who obtains a database dump can send it to the login endpoint and authenticate as any user without knowing the master password (pass-the-hash, issue #32). This breaks the ADR-001 guarantee that a full database leak yields nothing useful.

The PHC format adds a second problem. It embeds parameters and a salt, but the parameters are already stored separately as the user's KDF configuration, and nothing defines which salt the client should embed: a random one cannot be reproduced at login, and the KDF salt would only duplicate stored data. The only value the server needs from the client is the derived key.

The server must store a one-way function of what the client sends, so that what is stored is not enough to authenticate.

## Considered Options
1. **Plain SHA-256 of the Authentication Key**: stops replay. A leaked database still lets an attacker test master password guesses offline: each guess costs only the client-side Argon2id, with the salt and parameters taken from the same dump.
2. **Server-side Argon2id with a per-user salt**: stops replay and makes each offline guess more expensive, but costs memory and CPU on every login (a denial-of-service surface) and requires a new dependency. The client-side Argon2id already dominates the cost of a guess, so a second run adds roughly a factor of two.
3. **HMAC-SHA256 under a server-side secret (pepper)**: stops replay. Without the pepper, an attacker holding the database cannot compute the verifier for a guess, so offline guessing is impossible rather than slower. It is cheap and available in every standard cryptographic library, so it needs no new dependency.
4. **Augmented PAKE (SRP, OPAQUE)**: the server never sees a value that lets it impersonate the user. Already rejected in ADR-006 for its implementation complexity.

## Decision
The server will store a peppered verifier of the Authentication Key. The exact encoding is fixed in the [Cryptographic Specification](../cryptographic-specification.md).
- The client sends the raw Authentication Key (32 bytes, Base64) on registration, login and credential rotation, instead of a PHC string.
- The server computes `HMAC-SHA256(auth_pepper, Authentication Key)` and stores only this verifier. The Authentication Key is never stored or logged.
- On login, the server recomputes the verifier from the received key and compares it with the stored one in constant time.
- `auth_pepper` is a dedicated server secret of at least 32 characters from a cryptographically secure random source, read from the environment, generated independently of every other server secret, never stored in the database.
- The server treats the received Authentication Key and the stored verifier as distinct values that are never interchangeable.
- This refines **ADR-001**: its rule that the client never sends derived keys applies to keys able to decrypt vault data. The Authentication Key is sent by design since ADR-006 and cannot decrypt the vault.

## Consequences
### Positive
* **No pass-the-hash**: a value read from the database cannot be replayed to authenticate.
* **No offline guessing from a leaked database**: without `auth_pepper`, a dump does not let an attacker test a single master password guess.
* **Low cost**: one HMAC per request, no new dependency, no added denial-of-service surface.
* **Simpler protocol**: the client sends one fixed-size key; the PHC salt ambiguity disappears.

### Negative / Risks
* **Server compromise**: an attacker holding both the database and `auth_pepper` can test guesses offline again. Each guess still costs a full client-side Argon2id with the user's salt and parameters.
* **Live impersonation**: a compromised running server, or an observer who breaks TLS, sees the Authentication Keys of users who log in, can impersonate them toward the API and can test master password guesses offline against an observed key, at one client-side Argon2id run per guess. It cannot decrypt a vault without guessing the master password, provided the client code is not delivered by the compromised server. Removing this would require an augmented PAKE (option 4).
* **No pepper rotation**: changing `auth_pepper` invalidates every stored verifier. Rotation is not supported in this version.
* **Lost pepper**: losing `auth_pepper` locks every user out. It must be backed up with the same care as the database, but separately from it.
* **Data reset**: the stored PHC strings cannot be converted into verifiers. Since Babylon is a PoC with no production data, the database is reset when this decision is implemented. A deployed system would need to accept both formats and upgrade each user at the next login.
