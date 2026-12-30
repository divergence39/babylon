# ADR-009: User Identification - Keyed Blind Index

## Status
Accepted. Supersedes **ADR-008**. Amended: two points of the username normalization that the profile leaves open, or that libraries implement differently, are fixed. Amended by **ADR-013**: the normalization is based on the profile but not determined by it alone.

## Context
ADR-008 replaced plaintext usernames with a SHA-256 hash computed by the client, so that the username never leaves the client, and claimed that no PII is collected. The claim does not hold:
* Usernames have low entropy. Anyone holding the stored hashes (a database dump, a backup) can hash a dictionary of names, nicknames and leaked usernames and match it against the column. The hash is unkeyed and the same for every deployment, so one precomputed table serves every user at once.
* A per-user salt cannot fix this. The hash is the lookup key: the server must find the user from it before it knows who the user is, so the value must be deterministic and computable from the username alone.
* ADR-008 does not say how the username is normalized before hashing, so the same visible name typed on two devices can produce two different hashes.
* Superseding ADR-005 as a whole dropped its anti-enumeration mitigations (rate limiting, decoy responses), which still apply.

Making the stored value unusable for a dictionary attack requires a secret. A secret in the client is public by definition, so it can only live on the server.

## Considered Options
1. **Slow client-side hash** (Argon2id with an application-wide salt): needs no server secret, but a dictionary attack stays feasible, only slower, and the single global salt still lets one pass cover every user. Every login also pays the extra cost on the client.
2. **Keyed blind index on the server**: the client keeps sending a hash of the username; the server stores an HMAC of it under a server-side secret (pepper). Without the pepper, the stored values cannot be matched against any dictionary.
3. **Both**: adds the client-side cost of option 1 for a gain that only matters once the pepper has leaked too.

## Decision
Babylon will identify users through a keyed blind index computed by the server. The exact algorithms and labels are fixed in the [Cryptographic Specification](../cryptographic-specification.md).
- The client normalizes the username with the RFC 8265 `UsernameCaseMapped` profile, so usernames are case-insensitive and independent of the Unicode form produced by the device. Two clients that normalize differently would compute different lookup values, or one would reject a username that the other accepts, and the user could not log in from one of them. Two points are therefore fixed:
  - *Lowercase* is the full Unicode mapping, independent of the locale and including the final sigma: `ΟΔΟΣ` becomes `οδος`, not `οδοσ`. RFC 8265 only recommends the Unicode operation, and some PRECIS libraries leave the final sigma out. This choice matches the native lowercase functions of common languages, such as Python and JavaScript, except where their Unicode version differs (specification §1.1).
  - *Allowed characters* are checked before the lowercase mapping, in the order of the profile. A character that is not allowed is rejected, even if its lowercase form would be allowed. They are checked again on the result, and the set of allowed characters is the one of Unicode 6.3 (ADR-013).
- The client sends a domain-separated SHA-256 of the normalized username (the *lookup value*). The plaintext username never leaves the client.
- The server computes `HMAC-SHA256(username_pepper, lookup value)` (the *blind index*) and uses it as the only stored and queried username-derived value. The lookup value itself is never stored or logged.
- `username_pepper` is a dedicated server secret of at least 32 characters from a cryptographically secure random source, read from the environment, generated independently of every other server secret, never stored in the database.

### Mitigations carried over from ADR-005
* **Decoy responses**: for an unknown user, the login-options endpoint returns a deterministic decoy salt and the default KDF parameters, and login fails with the same error as a wrong password.
* **Uniform responses**: responses for unknown and existing users have the same shape, and the server does comparable work for both, computing the index whether or not the account exists. ADR-005 asked for constant-time responses; this is relaxed to comparable work, because registration already reveals whether a username is taken, so strict timing parity on the other endpoints would not prevent enumeration.
* **Rate limiting**: the registration, login-options and login endpoints must be rate limited. ADR-014 defines how.

## Consequences
### Positive
* **Dump-resistant identifiers**: a database leak without the server secrets reveals no username, and no candidate username can be tested against it.
* **Usable Security**: users keep authenticating with a memorable, case-insensitive nickname.
* **No extra client cost**: the client computes a single SHA-256.
* **Consistent design**: the same keyed-HMAC pattern already produces the decoy salts.

### Negative / Risks
* **Case-insensitivity has exceptions**: lowercase is not case folding. `STRASSE` and `straße` are two accounts, and so are `ΟΔΟΣ`, which becomes `οδος`, and `οδοσ` typed without the final sigma.
* **Server compromise**: an attacker holding both the database and `username_pepper` can run a dictionary attack against the index again. The guarantee is pseudonymity against a leaked database, not anonymity against the server.
* **Visible lookup value**: the lookup value is not secret. A party that sees it in transit or in a running server's memory can test candidate usernames against it, so it relies on TLS for confidentiality.
* **No pepper rotation**: changing `username_pepper` invalidates every stored index. Rotation is not supported in this version.
* **Data reset**: existing rows hold the unkeyed hash and cannot be converted without the original usernames. Since Babylon is a PoC with no production data, the database is reset when this decision is implemented. A deployed system would need a migration that re-indexes each user at the next login.
* **Registration reveals existence**: registering a taken username fails distinctly, so only rate limiting slows enumeration through it.
* **Lost pepper**: losing `username_pepper` makes every account unreachable. It must be backed up with the same care as the database, but separately from it.
* **Enumeration through the KDF parameters**: a user who chose non-default KDF parameters is distinguishable from an unknown user, because decoys always carry the defaults. This is accepted: deviating from the defaults is a deliberate choice of the user.
