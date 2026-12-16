# Babylon Cryptographic Specification

**Version:** 1
**Decisions:** ADR-001 (zero knowledge), ADR-006 (key splitting), ADR-009 (keyed blind index), ADR-010 (peppered verifier)

This document is the Cryptographic Specification registry announced by ADR-006. The ADRs record *why* a decision was taken. This document records *exactly what* the client and the server compute: algorithms, parameters, encodings, and what crosses the network or is stored. Any change to it bumps the version and needs an ADR.

## 1. Conventions

- **Binary values** on the wire and at rest use standard Base64 (RFC 4648 §4) with padding. A 32-byte value is 44 characters ending in a single `=`, with its unused bits set to zero, so each value has exactly one encoding.
- **Text** is converted to bytes as UTF-8, after the normalization stated for it.
- **`||`** is byte concatenation; `0x00` is a single zero byte.
- **Labels** such as `"babylon/username/v1"` are ASCII strings. They separate domains: the same input never yields the same output in two roles. The `v1` suffix lets a later scheme coexist with this one.
- **Randomness** comes from a cryptographically secure random number generator, on both the client and the server.

## 2. Overview

```
                     CLIENT                                              SERVER
username ─normalize─ SHA-256 ─► lookup value ────────────► HMAC(username_pepper) ─► username index  (stored)

master password ─normalize─┐
                           ├─ Argon2id ─► Master Key ─┬─ HKDF ─► Encryption Key      (never leaves the client)
kdf_salt + parameters ─────┘                          └─ HKDF ─► Authentication Key ─► HMAC(auth_pepper) ─► verifier (stored)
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
| `username_pepper`, `auth_pepper`, `fallback_salt_key` | operator | no | server environment only, never in the database |

Every request travels over TLS.

## 3. Username

### 3.1 Normalization (client)

The client applies the *enforcement* operation (RFC 8264 §7) of the RFC 8265 **`UsernameCaseMapped`** profile: width mapping, mapping to lowercase, Unicode NFC, the bidi rule, and the `IdentifierClass` repertoire, which excludes spaces. The *preparation* operation alone is not enough: it skips the case and NFC mappings. A username that the profile rejects, or that is empty, cannot be registered.

Usernames are therefore case-insensitive: `Alice` and `alice` are the same account, on any device or keyboard.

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

### 4.1 Master password normalization

The client applies the *enforcement* operation (RFC 8264 §7) of the RFC 8265 **`OpaqueString`** profile: non-ASCII spaces mapped to the ASCII space, Unicode NFC, case preserved. An empty result is rejected. Without normalization, the same password typed on two devices could produce two different keys, with no way to recover the account.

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

The client discards the Master Key once both keys are derived, and the Authentication Key once the request that uses it is sent.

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

## 7. Protocol flows

| Flow | Client sends | Server |
|---|---|---|
| Registration | lookup value, `kdf_salt`, KDF parameters, Authentication Key (`authentication_key`) | computes index and verifier, stores them with the salt and parameters |
| Login options | lookup value | computes the index; returns the stored salt and parameters, or the §5.2 decoy |
| Login | lookup value, Authentication Key (`authentication_key`) | computes index and verifier, looks up the user, compares in constant time |
| Credential rotation | user id (returned by login), current Authentication Key (`current_authentication_key`), new `kdf_salt`, new KDF parameters, new Authentication Key (`new_authentication_key`) | computes both verifiers, looks up the user by id, verifies the current key as in login, then replaces salt, parameters and verifier; the username index does not change |

## 8. Security properties

| Attacker holds | Outcome |
|---|---|
| Database dump | No username can be recovered or tested. No stored value can be replayed to log in. No master password guess can be checked, because the verifier needs `auth_pepper`. |
| Database dump and server secrets | Usernames can be tested with a dictionary. Each master password guess costs one full Argon2id run with the user's salt and parameters. Vaults stay encrypted. |
| Running server | Sees the lookup values and Authentication Keys of users who log in, so it can impersonate them toward the API and test master password guesses offline against an observed key, at one Argon2id run per guess with parameters the client accepted (§4.2). It cannot decrypt a vault without guessing the master password, provided the client code is not delivered by the compromised server. |
| Broken TLS on a request | Same as a running server, limited to the observed requests. |
| Access to the API only | Login options and login do not reveal whether an account exists (§5.2). Registration does, so enumeration through it is limited only by rate limiting (ADR-009). |
