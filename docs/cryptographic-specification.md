# Babylon Cryptographic Specification

**Version:** 5
**Decisions:** ADR-001 (zero knowledge), ADR-006 (key splitting), ADR-009 (keyed blind index), ADR-010 (peppered verifier), ADR-011 (session tokens), ADR-012 (master password requirements), ADR-013 (client stack and normalization), ADR-014 (rate limiting)

This document is the Cryptographic Specification registry announced by ADR-006. The ADRs record *why* a decision was taken. This document records *exactly what* the client and the server compute: algorithms, parameters, encodings, and what crosses the network or is stored. Any change to it bumps the version and needs an ADR.

The [test vectors](test-vectors.md) check a client against it, and the [HTTP contract](http-contract.md) says how the client uses the API.

## 1. Conventions

- **Binary values** on the wire and at rest use standard Base64 (RFC 4648 §4) with padding. A 32-byte value is 44 characters ending in a single `=`, with its unused bits set to zero, so each value has exactly one encoding.
- **Text** is converted to bytes as UTF-8, after the normalization stated for it.
- **`||`** is byte concatenation; `0x00` is a single zero byte.
- **Labels** such as `"babylon/username/v1"` are ASCII strings. They separate domains: the same input never yields the same output in two roles. The `v1` suffix lets a later scheme coexist with this one.
- **Randomness** comes from a cryptographically secure random number generator, on both the client and the server.

### 1.1 Relation to the RFCs

Argon2id, HKDF, SHA-256, HMAC and Base64 follow their standards without exceptions: any difference is a defect.

The normalization of usernames (§3.1) and passwords (§4.1) is **based on** RFC 8264, RFC 8265 and RFC 5893, but not determined by them alone. Those RFCs leave some points open, and libraries that implement them differ. **Where this document and an RFC differ, this document prevails.** A library that conforms to the RFCs is therefore not enough: its result must be the one stated here. The choices are:

| Point | Rule of this document | In the RFCs |
|---|---|---|
| Allowed characters | those of Unicode 6.3, including the properties used by the contextual rules (script, joining type, combining class). The set does not grow. | the set follows the Unicode version of the implementation; 6.3 is the version of the IANA registry |
| Order of the checks | characters are checked before the mappings and again after NFC | RFC 8265 checks them before; RFC 8264 §7 checks them after, and recommends reapplying the rules until the result is stable |
| Lowercase | full Unicode mapping, with the final sigma | recommended, not required |

Lowercase and NFC use the tables of Unicode 18.0; width mapping, spaces and Bidi classes those of Unicode 17.0. A client may use another version only if it gives the same results for every allowed character. For example, U+0295 counts as a cased letter up to Unicode 16, which changes the sigma that follows it.

Once accounts exist, changing any of these rules can lock users out.

## 2. Overview

```
                     CLIENT                                              SERVER
username ─normalize─ SHA-256 ─► lookup value ────────────► HMAC(username_pepper) ─► username index  (stored)

master password ─normalize─┐
                           ├─ Argon2id ─► Master Key ─┬─ HKDF ─► Encryption Key      (never leaves the client)
kdf_salt + parameters ─────┘                          └─ HKDF ─► Authentication Key ─► HMAC(auth_pepper) ─► verifier (stored)

session token (client memory only) ◄──────────────── random 32 bytes, at login ─► SHA-256 ─► session token hash (stored)
```

| Value | Produced by | Crosses the network | Stored by the server |
|---|---|---|---|
| Username | user | no | no |
| Lookup value | client | yes | no |
| Username index | server | no | yes |
| Master password | user | no | no |
| `kdf_salt` and KDF parameters | client, at registration and rotation | yes | yes |
| Master Key | client | no | no |
| Encryption Key | client | no | no |
| Authentication Key | client | yes | no |
| Verifier | server | no | yes |
| Session token | server, at login | yes | no |
| Session token hash | server | no | yes |
| `username_pepper`, `auth_pepper`, `fallback_salt_key` | operator | no | server environment only, never in the database |

Every request travels over TLS. Plain HTTP is allowed only for development, when the host is `localhost`, an address in 127.0.0.0/8 or `::1`.

## 3. Username

### 3.1 Normalization (client)

The rules are based on the **`UsernameCaseMapped`** profile of RFC 8265 (§3.3), but the RFC does not determine them alone: where the two differ, this document prevails (§1.1). The client applies these steps, in this order:

1. **Width mapping**: fullwidth and halfwidth characters (Decomposition_Type Wide or Narrow) become their decomposition mapping.
2. **Allowed characters**: every character must belong to the PRECIS `IdentifierClass` (RFC 8264 §4.2), which excludes spaces. A character that needs a contextual rule (RFC 8264 §4.2.2, RFC 5892 Appendix A) is allowed only where the rule is met. Both use the properties of **Unicode 6.3**, so a character added later is not allowed.
3. **Lowercase**: the full Unicode mapping, independent of the locale and including the final sigma. `ΟΔΟΣ` becomes `οδος`, ending in U+03C2.
4. **Unicode NFC.**
5. **Allowed characters, again**: the result of step 4 must satisfy step 2 as well.
6. **Bidi rule** (RFC 5893 §2), only if the username contains a character of Bidi class R, AL or AN. Combining marks (class NSM) are allowed inside right-to-left text, not only at its end.
7. **Not empty.**

The *preparation* operation of the RFC alone is not enough: it stops after step 2. Because of the order, a character that is not allowed is rejected even if a later step would turn it into an allowed one: the Kelvin sign (U+212A) is rejected, not turned into `k`.

A username that fails a step cannot be used. The client reports the error and never corrects the input, for example by removing a trailing space.

Usernames are therefore case-insensitive: `Alice` and `alice` are the same account, on any device or keyboard. Lowercase is not case folding, so a few spellings stay distinct, such as `STRASSE` and `straße` (ADR-009).

### 3.2 Lookup value (client)

```
lookup value = SHA-256("babylon/username/v1" || 0x00 || UTF-8(normalized username))
```

It is 32 bytes, sent Base64-encoded in the API field `username_hash`. It keeps the plaintext username off the network and out of server logs. On its own it does not protect the username: anyone who sees it can test candidate usernames against it. The protection of stored data comes from §3.3.

### 3.3 Username index (server)

```
username index = HMAC-SHA256(username_pepper, lookup value)
```

The input is the 32 decoded bytes of the lookup value; the output is stored Base64-encoded. The index is the only username-derived value stored and the only one used for lookups. The lookup value itself is never stored or logged (ADR-009).

## 4. Key derivation (client)

### 4.1 Master password

**Normalization.** The rules are based on the **`OpaqueString`** profile of RFC 8265 (§4.2). As for usernames, where the two differ, this document prevails (§1.1). The client applies these steps, in this order:

1. **Allowed characters**: every character must belong to the PRECIS `FreeformClass` (RFC 8264 §4.3). A character that needs a contextual rule (RFC 8264 §4.3.2, RFC 5892 Appendix A) is allowed only where the rule is met. Both use the properties of **Unicode 6.3**, so a character added later is not allowed, including many emoji.
2. **Spaces**: every other space (general category Zs) becomes the ASCII space (U+0020).
3. **Unicode NFC.**
4. **Allowed characters, again**: the result of step 3 must satisfy step 1 as well.
5. **Not empty.**

Case and width are preserved, and so are leading and trailing spaces. Because of the order, a Korean password typed as separate conjoining jamo is rejected, not composed. An emoji sequence joined by U+200D is rejected too. The client reports the error and never corrects the input. Without normalization, the same password typed on two devices could produce two different keys, with no way to recover the account.

**Requirements.** Where a password is chosen, at registration and at credential rotation, the client also applies ADR-012 to the normalized password:

- at least 15 Unicode code points;
- at least 10^14 guesses according to a strength estimator that runs on the device, unless the password is a passphrase generated by the client and accepted without changes;
- not equal, ignoring case, to an entry of the public list of common passwords included in the dictionaries of the estimator.

The client offers such a passphrase by default: six words separated by U+0020, each drawn independently and uniformly from a public list of at least 7 776 distinct words, each of at least three characters and without spaces. When it rejects a password, it says which rule failed.

At login the client applies the normalization alone. It never shortens a password.

### 4.2 Master Key

```
Master Key = Argon2id(
    password    = UTF-8(normalized master password),
    salt        = kdf_salt,
    memory      = kdf_memory_kb KiB,
    iterations  = kdf_iterations,
    parallelism = kdf_parallelism,
    version     = 0x13,
    length      = 32 bytes,
)
```

- **`kdf_salt`** (API field `salt`, `new_salt` on rotation) is 32 random bytes. The client generates a new one at registration and at every credential rotation and sends it to the server. The server stores it and returns it before each login. This replaces the server-generated salt of ADR-005: the client needs the salt at registration to derive the Authentication Key it sends.
- **Parameters** are chosen by the client within the bounds below. The server stores them with the salt and returns them with it.

| Parameter | Default | Minimum | Maximum |
|---|---|---|---|
| `kdf_memory_kb` | 65 536 (64 MiB) | 65 536 (64 MiB) | 1 048 576 (1 GiB) |
| `kdf_iterations` | 3 | 3 | 10 |
| `kdf_parallelism` | 4 | 1 | 16 |

- **Defaults** are the second recommended option of RFC 9106 §4.
- **Minimums** equal the defaults for memory and iterations, so a user can only raise the cost of an attack. Parallelism does not change the work an attacker pays per guess, only how fast the client finishes, so its minimum stays at 1.
- **Maximums** keep the derivation feasible in a web client.
- **Visibility of the choice:** decoy responses (§5.2) always carry the defaults, so a user who chose other values can be told apart from an unknown user. This is accepted (ADR-009).

**Both sides enforce these bounds.** The server rejects a registration or rotation whose `kdf_salt` is not 32 bytes or whose parameters fall outside them. The client rejects login options whose salt is not 32 bytes or whose parameters fall outside them, and does not run the KDF. Otherwise a malicious server could lower the parameters to make the Authentication Key it receives cheap to brute-force, or raise them to exhaust the client.

### 4.3 Encryption Key and Authentication Key

```
Encryption Key     = HKDF-SHA256(IKM = Master Key, salt = not provided, info = "babylon/encryption-key/v1",     L = 32)
Authentication Key = HKDF-SHA256(IKM = Master Key, salt = not provided, info = "babylon/authentication-key/v1", L = 32)
```

HKDF is defined in RFC 5869. With no salt provided, Extract uses a string of 32 zero bytes as the salt (RFC 5869 §2.2) and turns the Master Key into a pseudorandom key. Expand is a pseudorandom function keyed by that key: outputs with different `info` labels are independent, and neither reveals the other or the Master Key (ADR-006).

The client keeps these keys in memory only, and discards each of them as soon as it is no longer needed:

| Key | Discarded |
|---|---|
| Master Key | once both keys are derived |
| Authentication Key | once the outcome of the request that uses it is known, or the operation is abandoned. After a lost answer the client still needs it to find out whether the request was applied |
| Encryption Key | at logout, when the session ends, and on page reload or close |

### 4.4 Vault encryption

Not specified in this version. The Encryption Key is the root of every vault key. It may encrypt vault data directly or wrap a random vault key, so that a credential rotation re-encrypts one key instead of the whole vault. That choice belongs to the vault ADR.

## 5. Authentication (server)

### 5.1 Verifier

```
verifier = HMAC-SHA256(auth_pepper, Authentication Key)
```

The input is the 32 decoded bytes of the key, sent in the API field `authentication_key`. The output is stored Base64-encoded. The server computes the verifier at registration and rotation and stores it. At login it recomputes the verifier from the received key and compares it with the stored one in constant time. The server never stores or logs the Authentication Key. Where the platform allows it, the server keeps the decoded key in a buffer that it overwrites after use. This is best effort only: copies made by the runtime, such as the received text, may not be erasable (ADR-010).

### 5.2 Unknown users

For a lookup value with no account, the login-options endpoint returns:

```
decoy salt = HMAC-SHA256(fallback_salt_key, ASCII(Base64 lookup value))
```

together with the default KDF parameters of §4.2. The decoy is stable for the same username and cannot be told apart from a real salt without the key. Login with an unknown username fails with the same error as a wrong Authentication Key.

Responses for unknown and existing users have the same shape, and the server does comparable work for both: it computes the index, and at login the verifier, whether or not the account exists. Strict constant-time responses are not required (ADR-009).

### 5.3 Sessions

```
session token      = 32 random bytes
session token hash = SHA-256("babylon/session-token/v1" || 0x00 || session token)
```

**Issuance.** On a successful login the server generates the session token, stores its hash with the user id, the login time and the time of last use, and returns the token Base64-encoded in the API field `session_token`, with `Cache-Control: no-store` so that no cache or proxy keeps it. The token itself is never stored or logged. It has 256 bits of entropy, so its hash needs no pepper: a database dump yields hashes from which no token can be recovered or guessed (ADR-011).

**Transport.** The client sends the token in the `Authorization` header with the `Bearer` scheme (RFC 6750) on every authenticated request. It keeps the token in memory only, never in persistent browser storage or a cookie, and discards it on logout, after a successful credential rotation, on page reload or close, and when a request is rejected with the code `INVALID_SESSION`. Not every 401 ends the session: a credential rotation with a wrong current key answers `INVALID_CREDENTIALS` and leaves it valid.

**Verification.** The server decodes the presented token, rejecting anything that is not the canonical Base64 encoding of 32 bytes, computes its hash and looks up the session by that hash. Looking up by hash needs no constant-time comparison: the caller does not choose the hash the server searches for, and cannot learn anything about other tokens from the time the lookup takes.

**Lifetime.** A session is valid while both hold:

| Limit | Value | Measured from |
|---|---|---|
| Idle timeout | 15 minutes | last use |
| Absolute lifetime | 4 hours | login |

A session is expired from the instant either limit is reached.

Each accepted request postpones the idle timeout to between 14 and 15 minutes after it; the absolute lifetime and revocation still apply. The minute of tolerance lets the server skip the database write for a request that comes less than a minute after the last recorded use.

**Rejection.** A missing header, another scheme, a malformed token, an unknown hash and an expired session all fail with the same error and HTTP status 401, with a `WWW-Authenticate: Bearer` header. The response does not reveal which check failed.

**Revocation.**
- Logout deletes the session of the presented token. Other sessions of the user are not affected.
- Credential rotation deletes every session of the user, the current one included, in the same transaction that replaces the verifier.

**Cleanup.** A successful login deletes the expired sessions of its own user, in the same transaction that stores the new session. Cleanup never deletes a session that is valid when the login reads it. Expired sessions are rejected whether or not they have been deleted, so cleanup saves storage only, and whether any other expired session is deleted is left open.

## 6. Server secrets

| Secret | Environment variable | Used in | Requirement |
|---|---|---|---|
| `username_pepper` | `USERNAME_PEPPER` | §3.3 | at least 32 characters from a secure random source |
| `auth_pepper` | `AUTH_PEPPER` | §5.1 | at least 32 characters from a secure random source |
| `fallback_salt_key` | `FALLBACK_SALT_KEY` | §5.2 | at least 32 characters from a secure random source |

Each secret is the UTF-8 encoding of its environment value, which must be at least 32 characters drawn from a cryptographically secure random source, for example the Base64 encoding of 32 random bytes.

The three secrets must be generated independently, so that one leaking does not weaken the others. The API detects only the most common mistake, reusing a value, and refuses to start if two of them are equal. They are read from the environment and never committed, logged or stored in the database. The API refuses to start if any of them is missing or too short.

This version does not support rotating them:
- rotating `username_pepper` or `auth_pepper` invalidates every stored index or verifier;
- rotating `fallback_salt_key` changes every decoy and reveals which usernames have no account.

Sessions (§5.3) need no server secret: their security rests on the randomness of the token.

## 7. Protocol flows

| Flow | Client sends | Server |
|---|---|---|
| Registration | lookup value, `kdf_salt`, KDF parameters, Authentication Key (`authentication_key`) | computes index and verifier, stores them with the salt and parameters |
| Login options | lookup value | computes the index; returns the stored salt and parameters, or the §5.2 decoy |
| Login | lookup value, Authentication Key (`authentication_key`) | computes index and verifier, looks up the user, compares in constant time; on success opens a session, deletes the user's expired sessions (§5.3) and returns the session token (`session_token`) |
| Credential rotation | session token (`Authorization: Bearer`), current Authentication Key (`current_authentication_key`), new `kdf_salt`, new KDF parameters, new Authentication Key (`new_authentication_key`) | verifies the session and takes the user from it, verifies the current key as in login, replaces salt, parameters and verifier and deletes every session of the user, in one transaction; the username index does not change. The client logs in again with the new credentials |
| Logout | session token (`Authorization: Bearer`) | verifies the session and deletes it |

## 8. Security properties

| Attacker holds | Outcome |
|---|---|
| Database dump | No username can be recovered or tested. No stored value can be replayed to log in or to use a session. No master password guess can be checked, because the verifier needs `auth_pepper`. This row must be reviewed when vault encryption is specified (§4.4): a guess that decrypts a stored vault would be confirmed without the pepper. |
| Database dump and server secrets | Usernames can be tested with a dictionary. Each master password guess costs one full Argon2id run with the user's salt and parameters. Vaults stay encrypted. |
| Running server | Sees the lookup values and Authentication Keys of users who log in, so it can impersonate them toward the API and test master password guesses offline against an observed key, at one Argon2id run per guess with parameters the client accepted (§4.2). It cannot decrypt a vault without guessing the master password, provided the client code is not delivered by the compromised server. |
| Broken TLS on a request | Same as a running server, limited to the observed requests. |
| A session token (from client memory or an observed request) | Acts as the user toward the API until the session expires (§5.3: at most 15 minutes after the last use and 4 hours after login) or is revoked by logout or credential rotation. Cannot rotate the credentials without the current Authentication Key, cannot decrypt a vault and cannot test master password guesses offline. Whoever also knows the username, which gives the salt, can test guesses online through a credential rotation, as through a login, at one Argon2id run per guess and within the rate limit of ADR-014. |
| Access to the API only | Login options and login do not reveal whether an account exists (§5.2). Registration does, so enumeration through it is limited only by rate limiting (ADR-009, ADR-014). |
