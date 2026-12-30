# ADR-014: Authentication - Rate Limiting of the Authentication Endpoints

## Status
Accepted. Amends **ADR-011**: the API runs one worker process, not several.

## Context
ADR-009 requires the registration, login-options and login endpoints to be rate limited. Nothing limits request rates today (issue #41).

### What a limit protects
| Threat | Endpoint | Other defenses | What a rate limit adds |
|---|---|---|---|
| Enumeration of usernames | registration: 409 for a taken name, 201 for a free one. Login options: only the users with non-default KDF parameters | none; both are accepted by ADR-009 | the only control; it slows enumeration and does not prevent it |
| Mass creation of accounts | registration: every probe of a free name creates a row and takes the name | none | bounds the rows and names one source can take |
| Online guessing of one user's password | login | the client requires at least 10^14 estimated guesses (ADR-012), but the server cannot verify it; each guess also costs the attacker one Argon2id run | matters mostly for a weak password registered by a client that skips ADR-012 |
| A few guesses on many usernames | login, login options | as above | only a limit that does not depend on the username sees it |
| Exhaustion of the database | all three | operations are bounded to a few seconds and answer 503 | rejects the excess before the use case runs. Logins of one user wait for each other, failed ones included, and ADR-011 names rate limiting as the remedy. Checking the key before reserving the user row would remove the wait of failed logins without a limit |

Apart from the KDF parameters, the answers of login options and login do not tell a known username from an unknown one. The limit must not undo that: a rejected request must look the same for both.

### Facts about the current system
* **The API does not see the client address.** Caddy is the only published service, so the peer of every connection to the API is Caddy. By default Caddy discards the `X-Forwarded-For` sent by a client and writes the address it sees. Granian ignores the header unless the application is wrapped with its `wrap_asgi_with_proxy_headers`, told which peers to trust. It accepts addresses and networks; the name of a Compose service never matches, because the peer is compared by address. The default is `127.0.0.1` only, so without configuration the header is ignored silently.
* **On Docker Desktop, Caddy does not see it either.** In a test with `caddy:2-alpine` and a published port, a request from the host reached Caddy with the address of the bridge gateway. There, a limit per address is one limit shared by everyone. On Linux the same is expected for IPv6 clients (not tested): the Compose network is IPv4 only, and Docker then maps the IPv6 ports of the host to the IPv4 address of the container through its own proxy. The final deployment must be checked on its host, over IPv4 and IPv6.
* **The API runs one worker process.** The Dockerfile does not set `--workers`, whose default is 1. ADR-011 assumed several workers and excluded process memory for sessions on that ground.
* **A failed login is rolled back.** A counter kept in the database must be committed in a transaction of its own, or failed attempts would not be counted.
* **An unmapped 429 becomes a 500.** The handler of framework errors raises `KeyError` on purpose for a status missing from its table, so a 429 needs an entry or a handler of its own. The headers of domain errors are fixed per error type, so a variable `Retry-After` does not fit them today.
* **The integration tests share one application and one client address**, so the counters must be reset between tests.

### Constraints
* **Zero knowledge and confidentiality**: the lookup value is never stored or logged, and the username index is the only username-derived value stored (ADR-009). Counters and logs must respect both.
* **Personal data**: ADR-005 avoided storing personal data. An IP address can be personal data, and an unkeyed hash does not hide it, since all IPv4 addresses can be hashed quickly. An option that writes addresses to a store must limit how long they stay, or key them with a secret.
* **No account recovery** (ADR-012): an account disabled permanently is lost to its owner.
* **Clean Architecture** (ADR-002): a limit on addresses concerns delivery (HTTP); a limit on usernames is closer to an application rule and would sit behind a port.
* **HTTP contract**: rejections happen before any work, so that a 429 on a registration proves that this request created no user. The limits must also allow what the contract asks of a client: around a rotation, up to five login-options requests within about a minute, followed by a login.
* **New dependencies need explicit approval.** The rule on vetted libraries concerns cryptography, so it does not exclude a limiter written for the project.
* **The limit and its reset must be tested** (issue #41), preferably without waiting for real time.

### Reference points
* **NIST SP 800-63B-4 (§3.2.2)** allows at most 100 consecutive failed attempts on an account, then requires disabling the authenticator. It suggests waits that grow with the failures, for example from 30 seconds to an hour, to avoid locking out the owner.
* **OWASP Authentication Cheat Sheet** associates the counter of failed logins with the account rather than the address, and warns that a lockout can be used to deny service to others.
* **OWASP ASVS 5.0 (6.1.1)** requires documenting how rate limiting is configured and how it prevents malicious lockout.
* **Bitwarden** (Identity service, default configuration) allows 10 login requests per minute per address, and 60 per minute and 5 per second on any endpoint.
* **Vaultwarden** allows on average one login per 60 seconds per address, with bursts of 10, and counts an IPv6 /64 as one address.

## Considered Options
The choices depend on each other: the place (A) limits what can be counted (C) and where the counters live (B). [Coherent combinations](#coherent-combinations) lists the sets that fit together.

### A. Where the limit is enforced
1. **Reverse proxy, with the `caddy-ratelimit` plugin**: a sliding window for each key, kept in Caddy's memory.
   * Pros: rejects before the request reaches Python or the database; sees the peer address directly; can group IPv6 addresses; sets `Retry-After`; no application code.
   * Cons: Caddy has no built-in limiter, so the official image is replaced by one built with `xcaddy`, to be pinned and updated by us; the module is not an official Caddy one, and its only tag, v0.1.0 (August 2024), predates the grouping of IPv6 addresses (May 2026) and ignores that setting without an error, so the build must pin a commit; it cannot tell a failed login from a successful one; the body of the 429 must be written in the Caddyfile to match the error format of the API, and is missing from the OpenAPI schema; the limit is absent wherever the API runs without the proxy, tests included; testing it needs a container and real time.
   * Per username: not practical. A key can contain the whole request body, but the login body also contains the Authentication Key, which changes at every guess.
   * Variant: replacing Caddy with a proxy whose limiter is built in. No custom image, but another proxy to configure and learn, and the other cons remain.
     * **Traefik**: the period is configurable, so "3 per hour" is possible, and IPv6 addresses can be grouped.
     * **nginx**: rates are per second or per minute only, so "3 per hour" is not possible. The official Alpine images include a module for automatic TLS, to be loaded and configured.
2. **HTTP layer of the API** (ASGI middleware or FastAPI dependency):
   * Pros: versioned, typed and tested with the code; a fake clock tests the reset; can use the existing error format and be declared in the OpenAPI schema; applies however the API is deployed. A middleware runs before the body is read, and covers new endpoints and unknown paths by default; a dependency is declared on the endpoint it protects.
   * Cons: rejected requests still reach Python; needs the client address from the proxy, and a wrong trust configuration either merges every client into one or lets clients forge their address; a middleware does not know the username, runs outside the exception handlers and before routing, so it builds its own response and matches paths itself; a dependency runs only after the JSON is decoded, so broken bodies are not counted.
3. **Application layer, behind a port** called by the use cases:
   * Pros: knows the username index and the outcome of the login, so it can count failures only; unit tested with a fake, like the other ports.
   * Cons: runs last, after validation, which costs little because the server runs no slow hash; the use cases gain a responsibility and a new kind of domain error; the client address is an HTTP detail that should not enter this layer.
4. **Two levels**: a limit per address at the proxy or in the HTTP layer, and one per username in the application.
   * Pros: each level counts what it knows; the first bounds how many counters an attacker can create in the second.
   * Cons: two mechanisms to configure, test and document; a rejection may come from either.

A managed service in front of the proxy (for example, a CDN) is excluded: it would terminate TLS and see the Authentication Keys. A CAPTCHA is excluded too: it does not fit a terminal client and usually involves a third party.

### B. Where the counters live
For options A2 to A4.
1. **Memory of the API process**:
   * Pros: no infrastructure and no I/O; addresses and usernames are never written to disk.
   * Cons: a restart or deployment resets every counter; with N workers, the real limit is up to N times the configured one; needs a bound on the number of keys, and evicting keys under pressure forgets some counts. Usernames can be invented for free, so an attacker could push out its own counter; a new address costs more, although whoever holds an IPv6 /48 has 65,536 networks of size /64.
2. **PostgreSQL**:
   * Pros: already deployed; shared by all workers; survives restarts. If the database is down the endpoints answer 503 anyway, so the limiter adds no new way to fail.
   * Cons: every attempt, rejected ones included, costs a query and usually a write on the resource being protected, from the same connection pool; attempts on one key wait for each other; needs a table, a migration and a cleanup of old rows; stores addresses or indexes, including those of usernames that do not exist.
   * Variant: an `UNLOGGED` table skips the write-ahead log, so it writes faster, but it is emptied after a crash.
3. **Redis or Valkey**:
   * Pros: designed for this use: atomic counters, native expiry, low latency; shared by all workers; keeps the load off the main database.
   * Cons: a new service and a client library, for this purpose only (ADR-011 declined it for sessions); when it is down, the API must either accept requests without a limit or reject every login.

### C. What is counted
1. **Requests per client address** (IPv6 grouped by /64):
   * Pros: the only key that slows enumeration, mass registration and guessing across many usernames from one source; cannot lock out a user on another address.
   * Cons: an attacker with many addresses multiplies the limit; users behind the same NAT, VPN or Tor exit share it.
2. **Attempts per username** (keyed by the username index):
   * Pros: bounds the guesses against one account from any number of addresses; follows the OWASP advice.
   * Cons: whoever knows a username can keep its owner from logging in, for as long as they keep sending a few requests, even from one address; does nothing against enumeration, which uses each name once.
   * Variant: a high ceiling (for example, 100 failures per hour) next to a low limit per address. It makes denying access to the owner harder, not impossible, and allows more guesses.
3. **Attempts per username and address together**:
   * Pros: an attacker cannot lock out an owner who uses another address.
   * Cons: an attacker with many addresses multiplies the limit, as in C1.
4. **One global limit per endpoint**:
   * Pros: needs no key; caps total growth and load, even against many addresses.
   * Cons: a single attacker can use it up and block the endpoint for everyone.

These can be combined, for example C1 on every endpoint and C2 on login.

**All attempts or failures only**, for the counters per username:
* *All attempts*: simple, and can be decided before any work. A user who logs in often consumes the allowance, and an attacker who finds it partly consumed learns that someone else is using that username.
* *Failures only*: normal use consumes nothing. The outcome is known only after the check, so parallel attempts can exceed the limit unless each one is reserved first.
* *Failures, reset by a success*: what NIST recommends. An attacker who sees the counter reset learns that the account exists and that its owner just logged in.

### D. Algorithm
| | Memory per key | Accuracy | Notes |
|---|---|---|---|
| 1. **Fixed window** | one counter | up to twice the limit across the boundary of two windows | the simplest; one atomic statement in SQL |
| 2. **Sliding log** | one timestamp per request | exact | memory grows with the limit, which is small here; used by `caddy-ratelimit` |
| 3. **Sliding window counter** | two counters | approximate | smooths the boundary of option 1 |
| 4. **Token bucket / GCRA** | one or two numbers | exact on the average rate | allows a burst, then a steady rate, so one period can accept up to the burst plus the refill; a full bucket can be forgotten without changing any answer; used by Vaultwarden; two parameters to explain |

### E. What happens over the limit
1. **Reject until the window allows it**: every key recovers by itself.
   * Pros: predictable; `Retry-After` is exact; no extra state.
   * Cons: a patient attacker keeps the full average rate forever.
2. **Growing delay**: each further failure lengthens the wait, up to a cap.
   * Pros: tolerates a few mistakes and slows persistent attacks; suggested by NIST.
   * Cons: more state and rules, including when the delay decreases; combined with C2, an attacker can hold the owner at the longest wait.
3. **Lockout until an explicit unlock**: the strict reading of NIST.
   * Pros: a hard bound on the total number of guesses.
   * Cons: with no recovery channel, anyone who knows a username can destroy access to its account.

### F. Implementation, for options A2 to A4
Status on PyPI and GitHub at the end of December 2026.
1. **Code written for the project**:
   * Pros: no dependency; only the algorithm that is needed; uses the existing clock port and any store.
   * Cons: concurrency, expiry and bounds on memory are ours to get right and maintain.
2. **`limits`** (5.8.0, February 2026, MIT): algorithms D1 to D3 with memory, Redis, Memcached and MongoDB stores, and an asynchronous API.
   * Pros: established, typed, independent of the web framework, so it fits behind a port.
   * Cons: no PostgreSQL store; reads the system clock directly, so tests must patch it or wait; brings three dependencies of its own.
3. **`slowapi`** (0.1.10, June 2026, MIT): decorators for FastAPI over `limits`.
   * Pros: little code; the best known for FastAPI.
   * Cons: calls the synchronous API of `limits`, so a network store blocks the event loop; the key is computed from the request, not from the validated body, so a limit per username is awkward; few releases (the previous one is from February 2024).
4. **`pyrate-limiter`** (4.6.0, November 2026, MIT): D1, D2 and D4, replaceable clocks, memory, Redis and PostgreSQL stores.
   * Pros: active, no mandatory dependencies, the clock can be replaced in tests.
   * Cons: its PostgreSQL store is synchronous, needs `psycopg` next to `asyncpg`, and creates one table per counter, outside Alembic, which rules it out for a limit per address or username; frequent releases to follow.
5. **`throttled-py`** (3.5.0, August 2026, MIT): D1, D3 and D4, asynchronous API, memory with eviction, Redis and Valkey stores.
   * Pros: asynchronous throughout; no mandatory dependencies.
   * Cons: no PostgreSQL store; younger and less widespread than `limits`.

`fastapi-limiter` (0.2.0, February 2026) is a thin FastAPI layer over option 4 and adds no algorithm or store of its own. Version 0.2.0 declares Apache-2.0; since 20 December 2026 its repository carries a non-standard license (MITNC-1.0) that excludes one company, Anthropic, so later versions need a license check.

### G. The response
Common to every option: status 429, the error body of the API with a new code, and the same answer whether or not the account exists. The HTTP contract gains a row for it. The open points are:
1. **`Retry-After`** (RFC 9110):
   * Pros: tells the client how long to wait, as the contract already asks it to space its attempts.
   * Cons: on a counter per username, its value depends on the attempts of others.
2. **`Retry-After` and the `RateLimit` fields**:
   * Pros: a client can slow down before it is rejected.
   * Cons: still an Internet-Draft (revision 12, November 2026); the remaining allowance per username shows exactly how much activity that username has.
3. **No timing information**:
   * Pros: discloses nothing.
   * Cons: the client guesses the wait and may retry too early.

### H. Values
Three profiles, to compare orders of magnitude. The first three rows are per address, the last per username.

| | Strict | Medium | Permissive |
|---|---|---|---|
| Registration | 3 per hour | 10 per hour | 5 per minute |
| Login options | 10 per minute | 30 per minute | 60 per minute |
| Login | 5 per minute | 10 per minute | 30 per minute |
| Login, per username | 10 per hour | 10 per 15 minutes | 10 per minute |
| *Usernames one address can probe through registration* | *72 per day* | *240 per day* | *7,200 per day* |
| *Guesses against one username, from any number of addresses* | *240 per day* | *960 per day* | *14,400 per day* |

* **Strict** slows enumeration most, but a few people behind one NAT can exhaust registration, and ten wrong attempts by anyone keep a user out for up to an hour.
* **Medium** is close to the login limit of Bitwarden.
* No profile meets the NIST maximum of 100 consecutive failures, which only E3 enforces. Choosing E1 or E2 is a deviation to state.
* **Permissive** is unlikely to affect real users, and leaves enumeration practical.
* Even at 14,400 guesses per day, 10^14 guesses take about 19 million years: the limit per username matters only for passwords far weaker than ADR-012 requires.
* Without a limit per username, the last line grows with the number of addresses of the attacker.
* A repeated registration (HTTP contract, section 5.1) counts as a new request, so a very low registration limit can stop a client from resolving an unknown outcome.

### I. Credential rotation
`PUT /users/me/credentials` also checks an Authentication Key, but issue #41 does not list it.
1. **Leave it out**: guessing through it needs a valid session, which lasts at most 4 hours. For whoever holds a stolen token and knows the username, needed to obtain the salt, it is a way to test the password that escapes the limit on login. The Cryptographic Specification (§8) did not mention this path before version 5.
2. **Include it**, with the counter of the login or one of its own: closes that path, at the cost of a case the issue does not ask for. If the counter is shared, failed logins by strangers can block a rotation, unless it is per address.
3. **Include every endpoint in a general limit per address**, looser than the others (Bitwarden uses 60 per minute): also bounds the database lookups that logout and rotation make for any well-formed token, even an invented one. One more value to choose.

## Coherent combinations
| | S1. Proxy only | S2. API, in memory | S3. API, PostgreSQL | S4. API, Redis or Valkey | S5. Proxy and API |
|---|---|---|---|---|---|
| Choices | A1 | A2 or A4, B1 | A2 or A4, B2 | A2 or A4, B3 | A4, with A1 as first level and B1 or B2 for the second |
| Limit per address | yes | yes | yes | yes | yes |
| Limit per username | no | optional | optional | optional | yes |
| Counters survive a restart of the API | yes, but not one of Caddy | no | yes | yes | first level yes, second as S2 or S3 |
| Correct with several API workers | yes | no | yes | yes | first level yes, second as S2 or S3 |
| Load of rejected requests | none on the API | Python only | Python and database | Python and Redis | mostly none on the API |
| New parts to maintain | custom Caddy image | code or a library | code, table, migration | service, library, configuration | those of S1 and of S2 or S3 |
| Tests of the reset | container, real time | fake clock | fake clock and real database | container | both kinds |

## Decision
**Requests are counted per client address only** (C1), with IPv6 addresses grouped by /64. There is no limit per username:
- The limit per address already bounds the guesses that one source makes against one account, together with everything else that source does. A limit per username would add protection only against guesses spread over many addresses, which matter only for passwords far weaker than ADR-012 requires.
- A limit per username does not stop a flood of invented usernames, since each one starts with a new counter.
- It would let anyone who knows a username keep its owner from logging in, and there is no account recovery.

**Every endpoint is limited, and the limits differ** (I2 and I3). The endpoints that create users or handle credentials have a limit of their own. Every other path, unknown ones included, uses a general one, so a new endpoint is never left without a limit. This also bounds the requests with invented session tokens, each of which costs a query.

**The limit is an ASGI middleware** (A2), in the presentation layer. A rejected request never reaches the parsing of the body, the validation or the database, and broken bodies are counted too.
- It sends the 429 itself: an exception raised in a middleware does not reach the handlers of the API and would become a 500.
- The address comes from `X-Forwarded-For` through `wrap_asgi_with_proxy_headers` of Granian, which runs first and trusts only the network of the proxy.
- Limits are matched on method and path.

**The counters live in the memory of the process** (B1). The API runs one worker, which the Dockerfile will state explicitly. ADR-011 assumed several, and is amended; its decision on sessions does not change, because it also rests on surviving restarts and on revoking sessions in the transaction of a rotation. Moving to several workers requires reopening this point. The number of buckets is capped: full ones are dropped first, since a missing bucket and a full one are equivalent, then the least recently used.

**The algorithm is a token bucket** (D4), written for the project (F1). Each address has one bucket per limit. A request takes a token, and is rejected if none is left; tokens return at a constant rate up to the capacity. It stores two numbers per bucket, needs no timer and no dependency, and reads a monotonic clock passed from outside, so tests move time forward explicitly.

**A rejected request gets a 429** with the error body of the API, the code `TOO_MANY_REQUESTS` and a `Retry-After` with the seconds until the next token (E1, G1). It is the same whether or not the account exists, and an address recovers by itself.

**Values.** No standard sets a rate per address: NIST only caps the failures of an account, and OWASP leaves the numbers to the application. These follow the medium profile (H), except the two operations that check the password, login and rotation, which take the default login limit of Vaultwarden:

| Request | Capacity | Refill | Sustained rate |
|---|---|---|---|
| `POST /users` | 10 | 1 every 6 minutes | 10 per hour |
| `POST /auth/login-options` | 30 | 1 every 2 seconds | 30 per minute |
| `POST /auth/login` | 10 | 1 every minute | 1 per minute |
| `PUT /users/me/credentials` | 10 | 1 every minute | 1 per minute |
| anything else | 60 | 1 every second | 60 per minute |

At 1 per minute, one address has about 1,440 guesses per day on each of the two, instead of 14,400. Normal use does not reach it: a user logs in when a session ends, after 15 minutes without requests or 4 hours at most (ADR-011), or after a page reload, and a client sends a rotation only once.

A full bucket adds its capacity once: an address that has been idle can register up to 19 users in the first hour, then 10 per hour.

## Consequences
### Positive
* **The requirement of ADR-009 is met**, and registration is no longer an unlimited way to list usernames.
* **Bounded abuse from a single source**: accounts created, guesses and load on the database.
* **Cheap rejections**: a rejected request costs neither validation nor a database connection.
* **No new dependency and no new service.**
* **No lockout by username**: nobody can block an account from another address by failing its logins.

### Negative / Risks
* **Enumeration remains possible**: a limit slows one address, not an attacker who has many. Preventing it would require a registration that does not reveal whether a username is taken, or one that is closed or by invitation, which would also stop mass creation. Neither is a rate limit, so they belong to a separate decision.
* **Guesses against one account from many addresses are not bounded in total**: accepted, because every guess costs the attacker one Argon2id run, and ADR-012 requires a strong master password. Only the users of a client that ignores ADR-012 are exposed, since the server cannot verify it. This deviates from NIST SP 800-63B-4, which caps the consecutive failures of an account, and from the OWASP advice to count failures per account.
* **A flood from many addresses is not stopped**: accepted; each address gets its own allowance.
* **A restart resets every counter**, and several workers or replicas would multiply the limits.
* **The limits are matched on paths, away from the endpoints**: renaming a path without updating its limit silently moves it to the general one, so a test must check that every limit matches an existing endpoint.
* **Legitimate users can be rejected**: those who share an address, behind the same NAT, VPN or Tor exit, also share its limit.
* **The limit per address depends on the deployment**: a second proxy, a CDN or a different Docker network setup changes the address that is seen. A mistake is silent: either everyone shares one limit, or nobody is limited.
* **Clients must handle a new answer**: the HTTP contract, the OpenAPI schema and the client need the 429. A repeated write answered with a 429 still has an unknown outcome, because the first copy may have been applied.
* **The values are estimates**: no real traffic exists to calibrate them.
