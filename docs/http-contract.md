# Babylon HTTP Contract

What the API guarantees to a client, and what the client does with each answer.

- The [Cryptographic Specification](cryptographic-specification.md) defines every value sent here. References such as §4.2 point to it.
- The [test vectors](test-vectors.md) give the exact registration and login bodies for a sample user.
- The OpenAPI schema lists fields, bounds, statuses and codes. The running API serves it at `/openapi.json`, and as interactive documentation at `/docs`.

## 1. Conventions

Each endpoint has two parts, always kept apart:
- **Guaranteed**: behaviour of the API. Changing it is a breaking change.
- **Client**: what the client does. **Must** marks a rule that protects security or data; **should** marks a recommendation.

A **write** is a registration or a credential rotation. Its outcome is **unknown** when the answer does not prove whether it was applied ([section 5](#5-unknown-outcomes)).

In the examples, `<Base64>` is the encoding of 32 bytes defined in §1.

## 2. Common rules

### 2.1 Requests
- The client must not log or display request bodies, the `Authorization` header, keys or the session token.
- The client must not follow redirects: the body of a redirected request, with its keys, would go to another address. A browser told to refuse redirects reports them as a network failure.
- A request with a body must carry `Content-Type: application/json`. With another type, even a valid body answers 422.
- An authenticated request carries the header `Authorization: Bearer <session_token>`.

### 2.2 Errors
Every error of the API has this body:

```json
{"code": "INVALID_CREDENTIALS", "detail": "Invalid authentication credentials provided."}
```

- The client must decide on `code`, never on `detail`, whose text may change.
- A 4xx with a code listed in this document means that the request it answers changed no credentials and created no user. It does not prove that an earlier attempt, or another copy of the same request, was not applied: a browser or a proxy may send a request twice. A 5xx, or no answer, proves nothing.

| Answer | Meaning | Client |
|---|---|---|
| 400 `MALFORMED_BODY` | the body cannot be decoded | defect of the client: must not repeat the same request, shows a generic error |
| 422 `VALIDATION_ERROR` | broken JSON, another content type, or a missing or invalid field | as above |
| 401 `INVALID_SESSION` | the session is missing, expired or revoked | must discard the token and the Encryption Key, and asks for a login. During a rotation, [section 3.5](#35-put-usersmecredentials-rotation) comes first |
| 404 `PATH_NOT_FOUND`, 405 `METHOD_NOT_ALLOWED` | wrong address or incompatible version | configuration error: must not repeat the request |
| 429 `TOO_MANY_REQUESTS` | too many requests from the network address of the client ([section 2.4](#24-rate-limits)) | must wait at least the seconds in `Retry-After` before it sends the same kind of request again. Must not present it as a wrong password. May then repeat login options and login, with a limit |
| 500 `INTERNAL_SERVER_ERROR` | defect of the server | must treat a write as unknown; should not repeat other requests on its own |
| 503 `DATABASE_UNAVAILABLE` | temporary failure | must treat a write as unknown; may repeat login options and login, with increasing waits and a limit |
| no answer | network failure or timeout | as 503 |

Any other answer does not come from the documented API: it may come from a proxy, have no readable body or carry an unknown code.

| Status | Client |
|---|---|
| 3xx, such as the 307 for a path with a trailing slash | configuration error |
| 5xx, such as a 502 from a proxy | as 503 |
| anything else, including an unexpected 2xx | must treat a write as unknown; otherwise a generic error. Must not repeat other requests on its own |

### 2.3 Order of the checks
On an authenticated endpoint with a body, the API answers in this order:
1. 429 if the address of the client is over the limit. Nothing else is checked.
2. 400 or 422 if the body cannot be decoded or is not valid JSON, whether or not the session is valid.
3. 401 `INVALID_SESSION` if the session is not valid.
4. 422 if a field is missing or invalid.

### 2.4 Rate limits
Every request counts toward a limit, valid or not. Limits are per network address of the client and differ between endpoints ([ADR-014](adr/ADR-014-adoption-of-rate-limiting-for-authentication-endpoints.md)).

**Guaranteed**
- A 429 carries `Retry-After`, in whole seconds.
- It is the same whether or not the account exists.
- The request it answers was not processed: it created nothing, changed nothing and did not extend the session.

**Client**
- Must follow `Retry-After` and not rely on the values of the limits, which may change.
- Should tell the user how long to wait. The limit may have been used up by someone else behind the same address.

## 3. Endpoints

### 3.1 `POST /users` (registration)

```
→ {"username_hash": "<Base64>", "authentication_key": "<Base64>", "salt": "<Base64>",
   "kdf_memory_kb": 65536, "kdf_iterations": 3, "kdf_parallelism": 4}
← 201 {"user_id": "<UUID>"}
```

**Guaranteed**
- The user is created completely or not at all.
- A username is registered at most once.
- No session is opened.

**Client, before the request**
1. Must normalize the username (§3.1) and compute `username_hash` (§3.2).
2. Must normalize the master password, then check the result against its requirements (§4.1, [ADR-012](adr/ADR-012-adoption-of-master-password-requirements.md)).
3. Must generate a new random salt and derive the keys (§4.2, §4.3).

| Answer | Client |
|---|---|
| 201 | continues with the login |
| 409 `USER_ALREADY_EXISTS` | tries to log in with the same credentials, as in [section 5.1](#51-registration), and asks for another username only if the login answers `INVALID_CREDENTIALS`: an earlier copy of the request may have worked |

### 3.2 `POST /auth/login-options`

```
→ {"username_hash": "<Base64>"}
← 200 {"salt": "<Base64>", "kdf_memory_kb": 65536, "kdf_iterations": 3, "kdf_parallelism": 4}
```

**Guaranteed**
- Changes nothing, so it is safe to repeat.
- A valid hash gets a 200 whether or not the user exists. An unknown user gets a decoy salt, always the same for that hash, with the default parameters (§5.2).

**Client**
- Must check that the salt is the canonical Base64 of 32 bytes (§1) and that the parameters are within the bounds of §4.2. If a check fails, must not run the KDF.
- Must not present the answer as proof that the account exists.
- Must ask again each time it derives keys from a typed password for an existing account: another device may have changed the credentials.

### 3.3 `POST /auth/login`

```
→ {"username_hash": "<Base64>", "authentication_key": "<Base64>"}
← 200 {"session_token": "<Base64>"}
```

**Guaranteed**
- Each success opens a new session, independent of the others.
- The token appears only in this answer, which carries `Cache-Control: no-store`.
- An unknown user and a wrong key get the same error.

| Answer | Client |
|---|---|
| 200 | must keep the token in memory only (§5.3), and discards the Authentication Key (§4.3). Keeps `username_hash` in memory: a rotation needs it |
| 401 `INVALID_CREDENTIALS` | must say that the username or the password is wrong, without telling which. The next attempt starts again from the login options |
| 503 or no answer | may repeat the request: at worst, a session that nobody uses stays open until it expires |

### 3.4 `DELETE /auth/session` (logout)

```
→ Authorization: Bearer <session_token>, no body
← 204
```

**Guaranteed**: only the session of the presented token is revoked.

**Client**
- Must discard the keys and the token at once, without waiting for the answer.
- Must not repeat the request. If it is lost, the session expires on its own ([section 4](#4-session-end)).

| Answer | Client |
|---|---|
| 204, 401 `INVALID_SESSION` | logged out |
| anything else, or no answer | logged out on this device; should say that the server could not confirm it |

### 3.5 `PUT /users/me/credentials` (rotation)

```
→ Authorization: Bearer <session_token>
  {"current_authentication_key": "<Base64>", "new_authentication_key": "<Base64>", "new_salt": "<Base64>",
   "new_kdf_memory_kb": 65536, "new_kdf_iterations": 3, "new_kdf_parallelism": 4}
← 204
```

**Guaranteed**: salt, parameters and verifier are replaced together. The same transaction revokes every session of the user, this one included.

**Client, before the request**
1. Must ask for the current master password again, then normalize the new one and check it against its requirements (§4.1).
2. Must request the login options, and derive the current key from them. With a salt remembered from the login, a correct password would look wrong if another device had rotated the credentials.
3. Must generate a new random salt and derive the new keys.
4. Must keep the old and the new credentials (keys and salt) until the outcome is known.

The client must send the request once and must not repeat it, not even after a network failure.

After a 401, a 409 or a 429, the client must compare the salt ([section 5.2](#52-rotation)) before it discards anything or says that the rotation failed. If the request was sent twice, the first copy may have been applied while the answer belongs to the second. The table applies when the salt is still the old one.

| Answer | Client |
|---|---|
| 204 | must discard the token and the old keys, then logs in with the new credentials |
| 401 `INVALID_CREDENTIALS` | the current password is wrong: must keep the session, and asks for the password again |
| 401 `INVALID_SESSION` | the session had already ended: applies the common rule, and the password has not changed |
| 429 `TOO_MANY_REQUESTS` | nothing was checked: must keep the session, and may start again from the beginning after the wait |
| 404 `USER_NOT_FOUND` | the account no longer exists: must discard the token and all keys |
| 409 `USER_CONCURRENT_MODIFICATION` | another change came first: starts again from a login |

Discarding the old keys is safe only because no vault is stored yet. The decision on vault encryption (§4.4) must define how the vault moves to the new Encryption Key first.

## 4. Session end

A session ends at the first of these events:
- 4 hours after the login;
- between 14 and 15 minutes after the last accepted request (§5.3);
- a logout, or a rotation from any device.

An accepted request is one that passes the session check ([section 2.3](#23-order-of-the-checks)), even if it then fails for another reason. A 429, or a body that is not valid JSON, is answered before that check and does not extend the session. Typing or reading in the client does not extend a session. No answer carries the expiry time.

The client
- must lock, discarding the token and the Encryption Key, when it receives `INVALID_SESSION`. During a rotation it must first keep the new credentials and compare the salt ([section 5.2](#52-rotation));
- should lock on its own 14 minutes after the last accepted request, and 4 hours after the login;
- should not send requests only to keep the session open.

## 5. Unknown outcomes

When the outcome of a write is unknown, the client must not say that the operation failed: the server may have applied it.

### 5.1 Registration
1. Repeat the identical request, with the same salt and key.
2. **201**: the user is registered now.
3. **409 `USER_ALREADY_EXISTS`**: log in with the same credentials.
   - The login succeeds: the first request had worked.
   - 401 `INVALID_CREDENTIALS`: the username belongs to someone else.
   - Any other answer proves nothing: try the login again later.
4. **Any other answer** to the repeated request, a 429 included: still unknown. Repeat it with increasing waits, never shorter than `Retry-After`, and a limit.

As long as the outcome is unknown, the client must tell the user to try to log in with this password before registering again.

### 5.2 Rotation
Request the login options with the `username_hash` kept in memory, and compare the salt they return.

| Salt | Meaning | Client |
|---|---|---|
| the new one, of this or an earlier attempt | that rotation was applied | discards the token and the other credentials, and logs in with the ones that match the salt |
| the old one | not applied so far; the request may still complete | keeps both sets and checks again, for example after 5, 15 and 30 seconds |
| another one | another device rotated the credentials | discards everything and asks for a login |
| no usable answer | still unknown | keeps both sets and checks again |

If the salt is still the old one after the last check, the client says that the password has not changed so far. It may start a new rotation from the beginning, but must keep the credentials of the first attempt until one of the two is confirmed. The first request could still complete: the second would then fail with a 401, and the first salt would be the current one.

As long as the outcome is unknown, the client must tell the user what to do if the page is closed: try the new password first, then the old one.
