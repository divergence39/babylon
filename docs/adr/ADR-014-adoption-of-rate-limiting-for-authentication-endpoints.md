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
| Exhaustion of the database | all three | operations are bounded to a few seconds and answer 503 | rejects the excess before the use case runs. Logins of one user wait for each other, failed ones included. Checking the key before reserving the user row would remove the wait of failed logins without a limit |

Apart from the KDF parameters, the answers of login options and login do not tell a known username from an unknown one. The limit must not undo that: a rejected request must look the same for both.

### Facts about the current system
* **The API does not see the client address.** Caddy is the only published service, so the peer of every connection to the API is Caddy. By default Caddy discards the `X-Forwarded-For` sent by a client and writes the address it sees. Granian ignores the header unless the application is wrapped with its `wrap_asgi_with_proxy_headers`, told which peers to trust. It accepts addresses and networks; the name of a Compose service never matches, because the peer is compared by address. The default is `127.0.0.1` only, so without configuration the header is ignored silently.
* **The network of the proxy has no fixed address.** The Compose file does not set a subnet, so Docker chooses one.
* **On Docker Desktop, the proxy does not see the client address either.** In a test with `caddy:2-alpine` and a published port, a request from the host reached Caddy with the address of the bridge gateway. There, a limit per address is one limit shared by everyone, wherever it is enforced. On Linux the same is expected for IPv6 clients (not tested): the Compose network is IPv4 only, and Docker then maps the IPv6 ports of the host to the IPv4 address of the container through its own proxy.
* **The API runs one worker process.** The Dockerfile does not set `--workers`, whose default is 1. ADR-011 assumed several workers and excluded process memory for sessions partly on that ground.
* **A failed login is rolled back.** A counter kept in the database must be committed in a transaction of its own, or failed attempts would not be counted.
* **An unmapped 429 becomes a 500.** The handler of framework errors raises `KeyError` on purpose for a status missing from its table, so a 429 needs an entry or a handler of its own. The headers of domain errors are fixed per error type, so a variable `Retry-After` does not fit them today.
* **The clock port does not suit a limiter.** `IClock` belongs to the `auth` context and returns the time of day, which the system can move backwards. A limiter measures intervals, so it needs a monotonic clock.
* **The integration tests share one application and one client address**, so the counters must be reset between tests. They replace dependencies through `dependency_overrides`, which does not reach a middleware.

### Constraints
* **Zero knowledge and confidentiality**: the lookup value is never stored or logged, and the username index is the only username-derived value stored (ADR-009). Counters and logs must respect both.
* **Personal data**: ADR-005 avoided storing personal data. An IP address can be personal data, and an unkeyed hash does not hide it, since all IPv4 addresses can be hashed quickly. An option that writes addresses to a store must limit how long they stay, or key them with a secret.
* **No account recovery** (ADR-012): an account disabled permanently is lost to its owner.
* **Clean Architecture** (ADR-002): a limit on addresses concerns delivery (HTTP); a limit on usernames is closer to an application rule and would sit behind a port.
* **HTTP contract**: rejections happen before any work, so that a 429 on a registration proves that this request created no user. The limits must also allow what the contract asks of a client: around a rotation, up to five login-options requests within about a minute, followed by a login.
* **The limit and its reset must be tested** (issue #41), preferably without waiting for real time.

### Reference points
* **NIST SP 800-63B-4 (§3.2.2)** allows at most 100 consecutive failed attempts on an account, then requires disabling the authenticator. It suggests waits that grow with the failures, for example from 30 seconds to an hour, to avoid locking out the owner.
* **OWASP Authentication Cheat Sheet** associates the counter of failed logins with the account rather than the address, and warns that a lockout can be used to deny service to others.
* **OWASP ASVS 5.0 (6.1.1)** requires documenting how rate limiting is configured and how it prevents malicious lockout.
* **Bitwarden** (Identity service, default configuration) allows 10 login requests per minute per address, and 60 per minute and 5 per second on any endpoint.
* **Vaultwarden** allows on average one login per 60 seconds per address, with bursts of 10, and counts an IPv6 /64 as one address.

## Considered Options
Four choices shape the design: where the limit is enforced (A), what it counts (B), where the counters live (C) and who writes the limiter (D). They depend on each other, and [Coherent combinations](#coherent-combinations) lists the sets that fit together. The details (E to H) follow.

### A. Where the limit is enforced
1. **Caddy, with the `caddy-ratelimit` plugin**: keeps the current proxy and adds a sliding window for each key.
   * Pros: no change of proxy; can group IPv6 addresses; sets `Retry-After`.
   * Cons: Caddy has no built-in limiter, so the official image is replaced by one built with `xcaddy`, to be pinned and updated by us. The module is not an official Caddy one. Its only tag, v0.1.0 (August 2024), predates the grouping of IPv6 addresses (May 2026) and ignores that setting without an error, so the build must pin a commit.
2. **Another reverse proxy, with a built-in limiter**: replaces Caddy.
   * Pros: an official image and a maintained limiter, without the custom build of option 1.
   * Cons: a migration for one feature: routing and TLS are configured and checked again, in a tool to learn.

   | Proxy | Limiter | Automatic TLS | Limits for this use |
   |---|---|---|---|
   | **Traefik** | token bucket with any period; can group IPv6 addresses; a rule on method and path gives each endpoint its own limit | built in | the 429 has a plain text body, and one of its two forms has no `Retry-After` |
   | **nginx** | leaky bucket; rates per second or per minute only, so "3 per hour" is not possible | a module of the official Alpine images, to be loaded and configured | rejects with 503 unless told otherwise; its documentation mentions no `Retry-After` |
   | **HAProxy** | request rate per source over a chosen period, in a table with a maximum size | built in, but still marked experimental in version 3.4 | the rules are written by hand |

   Traefik is the strongest of the three: it offers the same algorithm as E4 and the least to add.
3. **ASGI middleware of the API**: runs before the framework handles the request.
   * Pros: runs before the body is read, so broken bodies are counted and a rejection costs almost nothing; covers new endpoints and unknown paths by default.
   * Cons: runs outside the exception handlers and before routing, so it builds its own response and matches methods and paths itself, away from the endpoints; `dependency_overrides` does not reach it, so its clock and the reset of its counters need another way in; does not know the username.
4. **FastAPI dependency**, declared on each endpoint:
   * Pros: the limit is written next to the endpoint it protects, with no table of paths to keep aligned; uses the existing exception handlers; the tests replace its clock as they already do for the use cases.
   * Cons: runs after the JSON is decoded, so broken bodies are read and not counted; an endpoint without the dependency has no limit, and nothing reports it; must be asynchronous, because synchronous dependencies run in several threads.
5. **Application layer, behind a port** called by the use cases:
   * Pros: knows the username index and the outcome of the login, so it can count failures only; unit tested with a fake, like the other ports.
   * Cons: runs last, after validation; the use cases gain a responsibility and a new kind of domain error; the client address is an HTTP detail that should not enter this layer.
6. **Two levels**: a limit per address in one of options 1 to 4, and one per username in option 5.
   * Pros: each level counts what it knows; the first bounds how many counters an attacker can create in the second.
   * Cons: two mechanisms to configure, test and document; a rejection may come from either.

The same differences separate every proxy (1 and 2) from the API (3 and 4):

| | Proxy | API |
|---|---|---|
| Rejected requests | never reach Python | reach Python |
| Client address | sees the peer directly | needs `X-Forwarded-For`. A wrong trust configuration merges every client into one or lets clients forge their address |
| Error format and OpenAPI schema | the body is copied into the configuration, where the proxy allows it, and is missing from the schema | the existing format, declared in the schema |
| Tests of the limit and its reset | a container and real time | a fake clock |
| Where the limit applies | only behind that proxy, so not in the tests of the API | wherever the API runs |
| Limit per username, or on failures only | not practical: the username is in the body, next to an Authentication Key that changes at every guess | possible, in option 5 |

A managed service in front of the proxy (for example, a CDN) is excluded: it would terminate TLS and see the Authentication Keys. A CAPTCHA is excluded too: it does not fit a terminal client and usually involves a third party.

### B. What is counted
1. **Requests per client address** (IPv6 grouped by /64):
   * Pros: the only key that slows enumeration, mass registration and guessing across many usernames from one source; cannot lock out a user on another address.
   * Cons: an attacker with many addresses multiplies the limit; users behind the same NAT, VPN or Tor exit share it.
2. **Attempts per username** (keyed by the username index):
   * Pros: bounds the guesses against one account from any number of addresses; follows the OWASP advice.
   * Cons: whoever knows a username can keep its owner from logging in, for as long as they keep sending a few requests, even from one address; does nothing against enumeration, which uses each name once.
   * Variant: a high ceiling (for example, 100 failures per hour) next to a low limit per address. It makes denying access to the owner harder, not impossible, and allows more guesses.
   * Counting failures only spares normal use, but the outcome is known only after the check, so parallel attempts must be reserved first. Resetting the count at a success, as NIST recommends, tells an attacker who sees the reset that the account exists and that its owner just logged in.
3. **Attempts per username and address together**:
   * Pros: an attacker cannot lock out an owner who uses another address.
   * Cons: an attacker with many addresses multiplies the limit, as in option 1, and one who tries many usernames gets a new counter for each.
4. **One global limit per endpoint**:
   * Pros: needs no key; caps total growth and load, even against many addresses.
   * Cons: a single attacker can use it up and block the endpoint for everyone.

These can be combined, for example option 1 on every endpoint and option 2 on login.

### C. Where the counters live
For a limit in the API. A proxy keeps its own counters in memory.
1. **Memory of the API process**:
   * Pros: no infrastructure and no I/O; addresses are never written to disk.
   * Cons: a restart or deployment resets every counter; with N workers, the real limit is up to N times the configured one; needs a bound on the number of keys, and evicting keys under pressure forgets some counts. Whoever holds an IPv6 /48 has 65,536 networks of size /64 to fill it with.
2. **PostgreSQL**:
   * Pros: already deployed; shared by all workers; survives restarts. If the database is down the endpoints answer 503 anyway, so the limiter adds no new way to fail.
   * Cons: every attempt, rejected ones included, costs a query and usually a write on the resource being protected, from the same connection pool; attempts on one key wait for each other; needs a table, a migration and a cleanup of old rows; stores addresses.
3. **Redis or Valkey**:
   * Pros: designed for this use: atomic counters, native expiry, low latency; shared by all workers; keeps the load off the main database.
   * Cons: a new service and a client library, for this purpose only (ADR-011 declined it for sessions); when it is down, the API must either accept requests without a limit or reject every login.

### D. Who writes the limiter
For a limit in the API. A library replaces only the counting. The client address, the limit of each endpoint and the 429 remain our code in every case.
1. **Code written for the project**:
   * Pros: no dependency; only the algorithm that is needed; the clock and the bound on the keys are part of its design.
   * Cons: expiry, eviction and rounding are ours to get right and maintain.
2. **A library**:
   * Pros: algorithms already tested by others.
   * Cons: a dependency to follow, for a small part of the work. None of those below offers both a clock that tests can replace and a bound on the number of keys in memory.

   Status on PyPI and GitHub at the end of December 2026. All are under the MIT license.

   | Library | Algorithms | Time to wait | Bound on the keys in memory | Clock |
   |---|---|---|---|---|
   | **`throttled-py`** 3.5.0 (August 2026) | E1, E3, E4 | yes | yes: the least recently used is dropped, 1,024 keys by default | monotonic, not replaceable |
   | **`pyrate-limiter`** 4.6.0 (November 2026) | E1, E2, E4 | yes | no: one bucket per address must be created and dropped by our code | monotonic, replaceable |
   | **`limits`** 5.8.0 (February 2026) | E1, E2, E3 | yes | no: keys only expire | time of day, not replaceable |
   | **`slowapi`** 0.1.10 (June 2026) | those of `limits` | yes | as `limits` | as `limits` |

   * `throttled-py` is the closest to what is needed: it lacks only the clock, so tests would replace an internal function or wait. It has no mandatory dependencies.
   * `pyrate-limiter` has no mandatory dependencies either, but leaves to us the part that is easiest to get wrong.
   * `limits` is the most established, and brings three dependencies of its own.
   * `slowapi` adds decorators for FastAPI, and calls the synchronous API of `limits`.
   * With PostgreSQL (C2) only `pyrate-limiter` has a store. It is synchronous, needs `psycopg` next to `asyncpg`, and creates one table per counter outside Alembic, which rules it out for a limit per address.

### Coherent combinations
| | S1. Proxy | S2. API, in memory | S3. API, PostgreSQL | S4. API, Redis or Valkey | S5. Two levels |
|---|---|---|---|---|---|
| Choices | A1 or A2, B1 | A3 or A4, B1, C1 | A3 or A4, B1, C2 | A3 or A4, B1, C3 | A6, B1 and B2, any of C |
| Limit per username | no | no | no | no | yes |
| Counters survive a restart of the API | yes, but not one of the proxy | no | yes | yes | depends on C |
| Correct with several API workers | yes | no | yes | yes | depends on C |
| Load of rejected requests | none on the API | Python only | Python and database | Python and Redis | as the first level |
| New parts to maintain | a custom image (A1) or a new proxy (A2) | code or a library | code, table, migration | service, library, configuration | those of both levels |
| Tests of the reset | container, real time | fake clock | fake clock and real database | container | those of both levels |

### E. Algorithm
| | Memory per key | Accuracy | Notes |
|---|---|---|---|
| 1. **Fixed window** | one counter and the start of the window | up to twice the limit across the boundary of two windows | the simplest; the whole allowance returns at once |
| 2. **Sliding log** | one timestamp per request | exact | memory grows with the limit, which is small here; used by `caddy-ratelimit` |
| 3. **Sliding window counter** | two counters | approximate | smooths the boundary of option 1 |
| 4. **Token bucket / GCRA** | one or two numbers | exact on the average rate; one period can accept up to the burst plus the refill, almost twice the limit when the two are equal | the allowance returns gradually; a full bucket can be forgotten without changing any answer; used by Vaultwarden and Traefik |

### F. Answer over the limit
Every option answers 429 with the error body of the API and a new code, the same whether or not the account exists.

**How long the client is rejected**
1. **Until the limit allows it again**: predictable, no extra state, and every key recovers by itself. A patient attacker keeps the full average rate forever.
2. **For a delay that grows with each failure**, up to a cap: tolerates a few mistakes and slows persistent attacks, as NIST suggests. It needs more state and rules, including when the delay decreases.
3. **Until an explicit unlock**: the strict reading of NIST, and the only hard bound on the number of guesses. With no recovery channel, anyone who knows a username could destroy access to its account.

**What the client is told**
1. **`Retry-After`** (RFC 9110): how long to wait. The HTTP contract already asks the client to space its attempts.
2. **`Retry-After` and the `RateLimit` fields**: a client can also slow down before it is rejected. The fields are still an Internet-Draft (revision 12, November 2026).
3. **Nothing**: the client guesses the wait and may retry too early.

### G. Which endpoints
The three endpoints of issue #41 are limited in every option. The open question is the others.
1. **Only those three.** `PUT /users/me/credentials` also checks an Authentication Key: whoever holds a stolen token and knows the username, needed to obtain the salt, could test the password there and escape the limit on login. Guessing through it needs a valid session, which lasts at most 4 hours.
2. **The rotation too**, with the counter of the login or one of its own. A shared counter gives one allowance for all password checks, but failed logins from the same address can then block a rotation, and a wrong current password uses up the logins needed right after it. Two counters avoid this, and give extra guesses only to whoever holds a stolen token and knows the username.
3. **Every path, with a looser general limit** for those without one of their own (Bitwarden uses 60 per minute): also bounds the database lookups that logout and rotation make for any well-formed token, even an invented one. One more value to choose, before the traffic of the vault is known.

### H. Values
Three profiles, to compare orders of magnitude. All are per address.

| | Strict | Medium | Permissive |
|---|---|---|---|
| Registration | 3 per hour | 10 per hour | 5 per minute |
| Login options | 10 per minute | 30 per minute | 60 per minute |
| Login | 5 per minute | 10 per minute | 30 per minute |
| *Usernames one address can probe through registration* | *72 per day* | *240 per day* | *7,200 per day* |
| *Guesses one address can make through login* | *7,200 per day* | *14,400 per day* | *43,200 per day* |

* **Strict** slows enumeration most, but a few people behind one NAT can exhaust registration.
* **Medium** has the login limit of Bitwarden.
* **Permissive** is unlikely to affect real users, and leaves enumeration practical.
* Even at 14,400 guesses per day, 10^14 guesses take about 19 million years: the limit on login matters only for passwords far weaker than ADR-012 requires.
* A repeated registration (HTTP contract, section 5.1) counts as a new request, so a very low registration limit can stop a client from resolving an unknown outcome.

## Decision
**A limit per client address, enforced by an ASGI middleware of the API, with token buckets in the memory of the process, written for the project**: combination S2, with A3, B1, C1 and D1.

### Where: an ASGI middleware (A3)
**The API rather than a proxy** (A1, A2). A proxy rejects earlier and does not need `X-Forwarded-For`. The API is preferred because the limit and its reset can be tested with a fake clock, the 429 has the format and the schema of every other error, and the limits apply wherever the API runs. The load that a proxy would spare Python is negligible at the scale of a PoC. Caddy also keeps its official image, which A1 would replace, and stays in place, which A2 would not allow.

**A middleware rather than a dependency** (A4). A dependency would be simpler: no table of paths, no response of its own, and tests that already know how to replace its clock. The middleware is preferred for two reasons:
- It covers every path by default, unknown ones included, and counts broken bodies.
- Learning how a middleware works is a goal of the project, which makes its extra cost acceptable.

The consequences for the code:
- The middleware belongs to the presentation layer.
- It sends the 429 itself: an exception raised in a middleware does not reach the handlers of the API and would become a 500.
- The address comes from `X-Forwarded-For` through `wrap_asgi_with_proxy_headers` of Granian, which runs first and trusts only the network of the proxy.
- The Compose file gives that network a fixed subnet, and passes the same value to the API as a setting, so the two cannot differ. The API refuses to start if the value is missing or is not a valid network, because Granian ignores a malformed one silently.
- Limits are matched on method and path.

### What: requests per client address (B1)
IPv6 addresses are grouped by /64. There is no limit per username (B2):
- It would let anyone who knows a username keep its owner from logging in, for as long as they keep trying. The variant with a high ceiling only raises the price: with the limit on login chosen below, two addresses are enough to reach 100 failures per hour.
- It would add protection only against guesses spread over many addresses, which matter only for passwords far weaker than ADR-012 requires.

Counting username and address together (B3) adds nothing to B1, which already bounds everything a source does. One limit for everyone (B4) would let a single source block an endpoint.

### Counters: the memory of the process (C1)
- **Not PostgreSQL** (C2): every rejected request would cost a query on the resource that the limit protects, and addresses would be stored.
- **Not Redis or Valkey** (C3): a new service for this purpose only.

What memory loses is acceptable: a restart gives each address one new allowance. The API runs one worker, which the Dockerfile will state explicitly. ADR-011 assumed several, and is amended; its decision on sessions does not change, because it also rests on surviving restarts and on revoking sessions in the transaction of a rotation. Moving to several workers requires reopening this point.

At most 10,000 buckets are kept at once, for all the limits together. They take about 3 MB, and leave room for at least 2,000 addresses, since each uses at most five: far more than a PoC expects. At the cap, the least recently used one is dropped: it is the most likely to be full, and a missing bucket and a full one are equivalent. Looking for the full ones first would mean going through all of them.

### Limiter: written for the project (D1)
The algorithm is small, and a library would leave the rest of the work to us. `throttled-py`, the closest, does not let tests replace its clock; `pyrate-limiter` does, but leaves the bound on the keys to us. The limiter reads a monotonic clock passed from outside, so tests move time forward explicitly.

### The details
- **A token bucket** (E4). Each address has one bucket per limit. A request takes a token, and is rejected if none is left; tokens return at a constant rate up to the capacity. Its peak is close to that of a fixed window (E1). It is preferred because a rejected client recovers gradually instead of waiting for the end of the window, and because a full bucket can be dropped safely. It needs no timer.
- **429 `TOO_MANY_REQUESTS` with `Retry-After`**, the seconds until the next token (F, option 1 of both). An address recovers by itself. A growing delay needs more state and rules; the `RateLimit` fields are not a standard yet.
- **A rejection is logged with the name of its limit only**, never with the address, which can be personal data. This is enough to see which limits are reached and to adjust the values.
- **Every path is limited** (G2 and G3). The endpoints that create users or handle credentials have a limit of their own. The rotation does not share the bucket of the login, so failed logins by others behind the same address cannot block a user who needs to change the password. Every other path, unknown ones included, uses a general one, so a new endpoint is never left without a limit.
- **Caddy limits the size of a body** to 16 KB, with its `request_body` directive, because the buckets count requests and not their size. The bodies of today are well below 1 KB; the vault will need a limit of its own.

### Values
No standard sets a rate per address: NIST only caps the failures of an account, and OWASP leaves the numbers to the application. These follow the medium profile, except the two operations that check the password, login and rotation, which take the default login limit of Vaultwarden:

| Request | Capacity | Refill | Sustained rate | Medium profile |
|---|---|---|---|---|
| `POST /users` | 10 | 1 every 6 minutes | 10 per hour | the same |
| `POST /auth/login-options` | 30 | 1 every 2 seconds | 30 per minute | the same |
| `POST /auth/login` | 10 | 1 every minute | 1 per minute | 10 per minute |
| `PUT /users/me/credentials` | 10 | 1 every minute | 1 per minute | not in the profile |
| anything else | 60 | 1 every second | 60 per minute | not in the profile |

* **Login is stricter than the strict profile** once the initial 10 attempts are used: one address has about 1,440 guesses per day, instead of the 14,400 of the medium profile. The rotation adds about 250 for each stolen token, whose session lasts at most 4 hours.
* **One person does not reach it**: a user logs in when a session ends, after 15 minutes without requests or 4 hours at most (ADR-011), or after a page reload, and a client never repeats a rotation on its own. People behind one address share 60 logins per hour.
* **The HTTP contract is respected**: the five login-options requests around a rotation, and the login that follows, fit in full buckets.
* **A full bucket adds its capacity once**: an address that has been idle can register up to 19 users in the first hour, then 10 per hour.

## Consequences
### Positive
* **The requirement of ADR-009 is met**, and registration is no longer an unlimited way to list usernames.
* **Bounded abuse from a single source**: accounts created, guesses and load on the database.
* **Cheap rejections**: a rejected request costs neither validation nor a database connection.
* **No new dependency and no new service.**
* **No lockout by username**: nobody can block an account from another address by failing its logins.

### Negative / Risks
* **The limit per address depends on the deployment**: a second proxy, a CDN or a different Docker network setup changes the address that is seen, and a mistake is silent. If clients can forge their address, nobody is limited. If they all share one, a single sender can use up the logins of everyone, which is worse than the lockout by username avoided above. The address must be checked on the final host, over IPv4 and IPv6, before the API is exposed.
* **The fixed subnet can collide** with another network of the host. Docker then refuses to create the network, so the mistake is visible.
* **Enumeration remains possible**: a limit slows one address, not an attacker who has many. Preventing it would require a registration that does not reveal whether a username is taken, or one that is closed or by invitation, which would also stop mass creation. Neither is a rate limit, so they belong to a separate decision.
* **Guesses against one account from many addresses are not bounded in total**: accepted, because ADR-012 requires a strong master password. Each guess also costs the attacker one Argon2id run, although it can be computed in advance, since login options gives the salt to anyone. This deviates from NIST SP 800-63B-4, which caps the consecutive failures of an account, and from the OWASP advice to count failures per account. Two kinds of users are exposed:
  * those of a client that ignores ADR-012, since the server cannot verify it;
  * those who reuse a password leaked elsewhere: a single guess is enough, so no limit would protect them.
* **A flood from many addresses is not stopped**: accepted; each address gets its own allowance.
* **The limit on the size of a body is in the proxy only**: the API alone, and its tests, do not have it. Its 413 comes from Caddy, so it does not have the error format of the API, and a client treats a write as unknown. A correct client never sends such a body.
* **The API is tied to one process**: several workers or replicas would multiply the limits. A restart resets every counter.
* **Eviction forgets counts**: whoever has enough addresses to fill the memory can push out the buckets of others. They gain little, because each new address already starts with a full bucket.
* **The limits are matched on paths, away from the endpoints**: renaming a path without updating its limit silently moves it to the general one, so a test must check that every limit matches an existing endpoint.
* **Legitimate users can be rejected**: those who share an address, behind the same NAT, VPN or Tor exit, also share its limit.
* **A web page can use up the limits of whoever opens it**: a browser lets any page send simple requests to the API, and they count toward the address of the visitor. Accepted: the page cannot read the answers, nothing is disclosed, and the limits recover once the page is closed.
* **Clients must handle a new answer**: the HTTP contract and the OpenAPI schema describe the 429; the client still has to handle it. A repeated write answered with a 429 still has an unknown outcome, because the first copy may have been applied.
* **The values are estimates**: no real traffic exists to calibrate them.
