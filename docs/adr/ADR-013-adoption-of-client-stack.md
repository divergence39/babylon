# ADR-013: Client - Shared Rust Core and Python Terminal Interface

## Status
Accepted. Amends **ADR-009** and **ADR-012**: the rules that normalize usernames and passwords are based on the RFCs but not determined by them alone.

## Context
All the cryptography of Babylon happens in the client (ADR-001), and no client exists yet. The first one covers authentication only: registration, login, credential rotation and logout. The vault follows later, but the choices made here will carry it.

Expected use of the vault: the user copies a password and pastes it where it is needed. Filling web forms automatically is not a goal for now. A web client is wanted later, to study how the same problems are solved in a browser.

What a client must do is already fixed by the [Cryptographic Specification](../cryptographic-specification.md), the [HTTP contract](../http-contract.md), the [test vectors](../test-vectors.md) and ADR-012. References such as §4.2 point to the specification. These constraints apply to every option:

* **Argon2id** with a 32-byte salt, 4 lanes by default (1 to 16 accepted) and 64 MiB to 1 GiB of memory (§4.2).
* **RFC 8265 normalization**, with the steps in the order of §3.1 and §4.1.
* **A strength estimator** that runs on the device, reports a number of guesses and includes a public list of common passwords (ADR-012).
* **Keys and session token in memory only** (§4.3, §5.3).
* **Vetted cryptographic libraries only**, no custom implementation.
* **No redirects** followed, and unknown outcomes resolved as the HTTP contract requires (sections 2.1 and 5).
* **TLS on every request** (§2). The development stack serves plain HTTP on `localhost` only.

Two approaches are excluded from the start:
* **Pages rendered by a server that receives the master password**, because the password must never leave the device.
* **libsodium and its bindings**, such as PyNaCl: `crypto_pwhash` accepts only 16-byte salts and always uses one lane.

The API configures no CORS today. The CI checks `api/` only. ADR-003 chose Python for the backend partly because it was already known and the project has one developer.

## Considered Options

The decisions depend on each other: the kind of client (A) limits the language (B), which limits the libraries (C). Delivery (E) and the Content Security Policy (F) concern mostly web clients.

### A. Kind of client
1. **Web application**: a single-page application that runs in the browser.
   * Pros: nothing to install; works on every system; easy to show; ADR-011 and the specification already consider page reloads and injected scripts; the browser can hold the Encryption Key as a non-extractable key (H3).
   * Cons: the browser downloads the code again from a server, so whoever controls that server can replace it and capture the master password. This breaks the condition of §8 when the API server delivers it (E). A script injected in the page can use an open vault. Every reload asks for the master password.
   * Clipboard: copying takes one click. Clearing it later is unreliable once the page has lost the focus, and a page cannot keep the password out of the clipboard history of Windows.
2. **Browser extension**:
   * Pros: packaged code, not downloaded at each use; always at hand in the browser; it can also fill web forms.
   * Cons: filling forms is outside the current scope. Chrome stops the service worker of an extension after 30 seconds of inactivity and its variables are lost, so the session needs `chrome.storage.session`, which stays in memory but must be explicitly accepted by the specification. Differences between browsers and review by the stores. Extensions that insert elements into pages are exposed to clickjacking.
3. **Desktop application**:
   * Pros: installed code, which the API server cannot change; full interface for the vault; access to the system: automatic lock, biometrics, clipboard cleared on a timer and kept out of the Windows history.
   * Cons: packaging, signing and updates for each operating system; more work before the first login works.
4. **Terminal client**: separate commands, an interactive shell, or a full-screen text interface (TUI).
   * Pros: installed code; no injected scripts, CORS or Content Security Policy; little interface work for the four authentication flows; easy to test against the real API.
   * Cons: with separate commands the session is lost between one command and the next, unless a background process holds it. A shell or a TUI does not have this problem. Less comfortable for browsing a vault and for users who avoid the terminal.
   * Clipboard: through the terminal, copying depends on the terminal in use. Through the functions of the system, the client can also clear the clipboard on a timer and keep the password out of the Windows history, as a desktop application does.
5. **Mobile application**:
   * Pros: hardware-backed storage, biometrics; the device most often at hand.
   * Cons: platform SDKs, emulators, signing and stores; an API reachable from the phone; stacks of their own (B5). 1 GiB for Argon2id may not be available.
6. **More than one client**, one after the other:
   * Pros: each covers the limits of the other; a second independent implementation tests the specification.
   * Cons: every flow is written and maintained twice, unless the core is shared (G4). Both must pass the same test vectors.

### B. Language and framework
Whatever the language, its package registry is a supply-chain risk: in April 2026, for example, the npm package of the Bitwarden command-line client was compromised. The number of transitive dependencies widens the exposure.

1. **TypeScript** (web, extension, desktop with Electron or as the interface of Tauri, terminal with Node.js).
   * Pros: the natural language of the browser; the largest choice of interface libraries; types can be generated from the OpenAPI schema.
   * Cons: a toolchain new to this repository; usually many transitive dependencies; secrets cannot be reliably erased from memory.
   * Framework for the interface:

     | Framework | Pros | Cons |
     |---|---|---|
     | React | the most used; most libraries and examples | routing and state are separate choices |
     | Vue | official router and store; gentle learning curve | smaller ecosystem than React |
     | Svelte | little code for each component | smaller ecosystem |
     | Solid | fine-grained updates, small runtime | small community; major version 2 is recent |
     | Angular | dependency injection and structure included | heavy for a few screens |
     | None | fewest dependencies | state and rendering by hand, harder once the vault arrives |

2. **Python** (terminal with Typer or Textual, desktop with PySide6).
   * Pros: already known; reuses the tools of the backend (uv, Ruff, mypy, pytest); one maintained library covers Argon2id and HKDF.
   * Cons: no practical path to the browser; standalone executables are awkward to build and large; secrets cannot be reliably erased; sharing a language with the API invites sharing code, which would couple the two.
3. **Rust** (terminal, desktop with Tauri, browser through WebAssembly).
   * Pros: the best control over the secrets it holds in memory (`zeroize`); one core can serve a terminal, a desktop and a web client.
   * Cons: demanding to learn; slower first version; a web or Tauri interface normally adds TypeScript as well.
4. **Go** (terminal).
   * Pros: one executable, with nothing else to install; Argon2id, HKDF and RFC 8265 in modules maintained by the Go project; simple language.
   * Cons: little support for desktop and web interfaces; erasure of secrets is experimental and limited to Linux; its RFC 8265 module needs adaptation in several points (C3).
5. **Mobile stacks** (Kotlin, Swift, Flutter, React Native): needed only by A5. Their libraries are not compared here.
6. **Two languages**: a core in Rust, called by an interface in Python (through PyO3) or in TypeScript (through WebAssembly).
   * Pros: each language does what it is good at; the core is written once for every client (G4); the interface keeps a known language.
   * Cons: two toolchains; a native module to compile for each operating system and Python version, or for a stable interface shared by several versions; the boundary between the languages to design, test and type by hand.
   * A core in Python would need a whole Python interpreter in the browser, without threads. A core in Go or TypeScript is harder to call from Python.

For a desktop client, the shell is a further choice:

| Shell | Pros | Cons |
|---|---|---|
| Tauri | keys and requests can stay in the Rust process, out of the page; small packages | two languages; uses the web engine of the system, which differs between systems |
| Electron | one language; same engine everywhere | large; the isolation between page and system must be configured with care; engine updates must be shipped by the project |
| PySide6 | Python only; no web page, so no injected scripts | large packages; more work for a modern look |

### C. Libraries
Versions and releases checked on 2026-12-24. The libraries of the core, and `precis-i18n`, have been run against the test vectors (see "Verification"). What follows about the others comes from documentation and source code.

**C1. Argon2id**

| Option | Pros | Cons |
|---|---|---|
| `hash-wasm` (TypeScript) | widely used; no dependencies; accepts the parameters of §4.2 | one thread, whatever the number of lanes; no published audit; needs `'wasm-unsafe-eval'` (F) |
| `@noble/hashes` (TypeScript) | no WebAssembly; no dependencies | the audit of the library, in 2022, did not include Argon2; its documentation says that Argon2 cannot be fast in JavaScript; its default limit is exactly the 1 GiB maximum |
| Web Crypto | native, no dependency | Argon2 is only a proposal: MDN does not list it among the supported algorithms |
| `crypto.argon2` (Node.js 24.7 or later) | built in | not available in browsers |
| `cryptography` (Python) | also provides HKDF and authenticated encryption; runs lanes in parallel; can write the key into a buffer supplied by the caller; OpenSSL erases its working memory | the password typed by the user is a Python string, whose copies cannot be overwritten |
| `argon2` (Rust) | can work in memory supplied by the caller, which can then erase it; optional parallel lanes; also compiles to WebAssembly | parallel lanes are not available by default |
| `golang.org/x/crypto/argon2` (Go) | runs lanes in parallel | does not erase its working memory |

**C2. HKDF** is available everywhere: Web Crypto, `cryptography`, the `hkdf` crate and the Go modules. So is authenticated encryption, which the vault will need, although in Rust it is a separate library. Neither affects the choice.

**C3. RFC 8265 normalization.** This is where the ecosystems differ most. None of the libraries follows version 3 of the specification exactly:

| Library | Difference from §3.1 and §4.1 | Vectors of version 3 that fail without adaptation (expected, for the libraries not run) |
|---|---|---|
| `precis-i18n` (Python), released in December 2026 | checks the allowed characters last, by explicit choice of its author | `kelvin-sign`, `middle-dot-uppercase`, `hangul-conjoining-jamo` (username and password) |
| `precis-profiles` (Rust), released in September 2026 | converts to lowercase one character at a time, so it ignores the final sigma; rejects right-to-left usernames in which a combining mark is followed by any other character; allows only the characters of Unicode 6.3 (2013), the version of the official PRECIS registry | `final-sigma` |
| `precis-wasm` (npm), WebAssembly build by the author of the Rust crate; version 0.1.0, few users | as the Rust crate; exposes only the complete operations, not the single steps | `final-sigma` |
| `@tynor/precis` (npm), last release in 2021, few users, no public repository declared | same order as the specification, but accepts an empty password; defects in the bidi check of text ending with a combining mark and in the rules of U+0375 and U+30FB; Unicode 13 tables | `empty` (password) |
| `golang.org/x/text/secure/precis` (Go) | checks the allowed characters last; ignores the final sigma; accepts an empty username; applies the bidi rule to every non-ASCII username, so it rejects `1josé` | the four of Python, `final-sigma`, `empty` (username) |

The vectors of version 3 did not cover the defects on right-to-left text. Those on U+0375, U+30FB and `1josé` are still not covered: a library can pass all the vectors and still differ from the specification.

How to close the gap:
1. **Adapt a library**: call its public functions in the order of the specification, for example checking the allowed characters first.
   * Pros: little code; the Unicode tables stay in the library.
   * Cons: the adaptation is ours to test; it may break with a new version of the library. The effort differs: the Python library exposes every step; the Rust one needs a different lowercase and bidi check; the Go one needs the check before the mappings and a different use of the bidi rule; the npm ones need corrections around operations that cannot be split.
2. **Write the two profiles** on top of the Unicode functions of the language.
   * Pros: exactly the specification; no small, little-used dependency.
   * Cons: character tables, contextual rules and the bidi rule to write and maintain. It is not cryptography, but a mistake locks users out.
3. **Accept ASCII only**, by amending the specification.
   * Pros: normalization becomes trivial and identical everywhere.
   * Cons: excludes accented letters from passwords and usernames; changes the specification and the vectors; hard to reverse once clients disagree on what is accepted.
4. **Accept the behaviour of the library**, and align the specification and the vectors with it.
   * Pros: no code of our own.
   * Cons: the specification no longer follows RFC 8265 exactly; every client must use the same library, or reproduce its behaviour.

**C4. Strength estimator** (ADR-012)

| Option | Pros | Cons |
|---|---|---|
| `@zxcvbn-ts/core` (TypeScript) | maintained; dictionaries for many languages, Italian included; evaluates the first 256 characters by default | more packages; dictionaries increase the download |
| `zxcvbn` (Python) | reports the number of guesses | last release in February 2025; English dictionaries only; refuses more than 72 characters by default, so the client must pass only the beginning |
| `zxcvbn` (Rust) | maintained; reports the number of guesses; evaluates the first 100 characters by itself | English dictionaries only |
| Go ports of zxcvbn, such as `ccojocar/zxcvbn-go` | no other language needed | several ports, of which some are no longer updated |

English dictionaries leave the risk, already stated by ADR-012, of accepting predictable passwords in other languages. The client may add its own entries.

**C5. Word list for the generated passphrase** (ADR-012). The large list of the EFF has 7,776 distinct English words of at least three characters, so it meets the requirement. Users who speak another language may find its words harder to remember. A list in another language must be checked against the same rule, and its license against the one of the project.

**C6. HTTP library.** It carries the Authentication Key and the session token. Whatever the library, the client must refuse redirects, set timeouts, verify certificates, turn off automatic retries of a rotation and log no request.

| Option | Redirects by default | To note |
|---|---|---|
| `fetch` (TypeScript) | followed; can be refused for each request | the browser may send a request twice (HTTP contract, section 2.2) |
| `httpx` (Python) | not followed | synchronous and asynchronous; no automatic retries by default; can be tested without a network; already a development dependency of the API; uses the proxy settings of the environment and its own list of certificate authorities by default |
| `aiohttp` (Python) | followed | asynchronous only; repeats `PUT` and `DELETE` on its own after a lost connection, which the HTTP contract forbids for a rotation, and offers no public setting to stop it; more dependencies |
| `requests` (Python) | followed | the best known; synchronous only, so it needs a thread to keep the interface responsive |
| `urllib3` (Python) | followed | no dependencies; synchronous only; its default retries include `PUT` and must be turned off |
| `reqwest` (Rust) | followed, up to 10 | |
| `net/http` (Go) | followed, up to 10 | in the standard library |

**C7. Library of the terminal interface** (Python)

| Option | Pros | Cons |
|---|---|---|
| Textual | complete widgets, masked input, lists and tables that a vault needs; runs work in the background; includes a driver for tests; typed | frequent releases, with several major versions in a short time; a crash prints the values of local variables, and avoiding it relies on an internal method; its clipboard goes through the terminal |
| prompt_toolkit | mature and stable; one dependency; excellent text input | few ready widgets: screens, lists and navigation are built by hand; rare releases |
| urwid | mature; active | dated model and look; less convenient on Windows; LGPL license |
| Typer or questionary, with Rich | the least code; good for a sequence of questions | not a full screen: a vault would need another library later |

**C8. Bridge between Rust and Python**

| Option | Pros | Cons |
|---|---|---|
| PyO3 with maturin | the most used; Rust types become Python classes; can release the lock of the interpreter; used by `cryptography`; works with `uv` | serves Python only; type declarations are written by hand, as their generation is still experimental |
| UniFFI | one description of the interface produces bindings for Python, Kotlin and Swift; useful for a mobile client | less natural Python code; the bindings for the browser are maintained by third parties; no stable version 1 yet |
| C interface, called with `cffi` or `ctypes` | teaches how languages communicate at the lowest level; usable from any language | manual conversion and memory management; unsafe code on both sides, where an error can expose or corrupt memory |
| WebAssembly run by Python with `wasmtime` | the same compiled file for the terminal and the browser | conversions partly by hand; heavier; slower derivation; unusual, with few examples |
| Separate process that exchanges messages | keys isolated from Python; any language | a protocol, a process to start and stop; no use in the browser |

### D. Where the key derivation runs
**D1. Without blocking the interface**
1. **Same thread as the interface**: simplest, but the interface freezes for the whole derivation.
2. **A worker started for each derivation** (a Web Worker, or a thread): the interface stays responsive and the memory of Argon2id is released at the end. Some message passing.
3. **A long-lived worker or process that also holds the keys** (H2): as option 2, and the keys never reach the interface. More design work.

With `argon2` on one thread, the derivation took about 0.1 seconds with the default parameters and 2 seconds with 1 GiB, on a desktop computer. The browser libraries of C1 use one thread, so 4 lanes give no speedup.

**D2. When the memory cannot be allocated.** Every client creates accounts with parameters it chooses, so values above the defaults appear only if a client offers them. A native client on a desktop can normally allocate 1 GiB. In mobile browsers, reported limits vary with the device and the free memory, often below 1 GiB, and Safari has been reported to close the page instead of returning an error.
1. **Always create accounts with the defaults**, accept any valid parameters at login, and explain the failure when the memory is missing.
   * Pros: no change to the specification; every account created this way opens on every device that has 64 MiB to spare.
   * Cons: an account created with more memory by another client may not open; where the browser closes the page, no explanation can be shown.
2. **Let the user raise the parameters**, after a trial derivation on the device.
   * Pros: stronger protection for those who want it.
   * Cons: proves nothing about the user's other devices; parameters other than the defaults tell an existing account apart from an unknown one (§4.2).
3. **Lower the maximum in the specification.**
   * Pros: every valid account opens on every supported device.
   * Cons: changes the specification, the API and the vectors; gives up the strongest settings.

### E. Delivery and CORS
**Web client**
1. **Same origin as the API**, served by the existing Caddy.
   * Pros: no CORS; one deployment; simplest.
   * Cons: whoever compromises the server also controls the client: §8 no longer protects the vault from it.
2. **Another origin on another host**, such as a static hosting service.
   * Pros: compromising the API does not change the client.
   * Cons: the static host must be trusted instead; two deployments; the API must allow exactly that origin, the methods `POST`, `PUT` and `DELETE`, and the headers `Authorization` and `Content-Type`.
3. **Another origin on the same host**:
   * Pros: separate deployments.
   * Cons: needs CORS; the same host still controls the client.
4. **Run locally by the user**, from a release or a container.
   * Pros: the code changes only when the user updates it.
   * Cons: loses the main advantage of the web, no installation; CORS for a local origin.

No option removes the risk that the server delivering a web client can change it. Integrity attributes do not help, since the same server delivers them. Browsers are working on a public log of the code of a site (WAICT), but only an experimental prototype exists, in Firefox Nightly.

**Installed client**

The address of the API must be configurable, and the client must refuse plain HTTP except on the loopback address.
1. **Built from source**: nothing to publish or sign; for developers only.
2. **Package registry** (PyPI, npm, crates.io): one command to install and update; exposed to the theft of publishing credentials.
3. **Signed releases** for each system: the most convenient for users; certificates to buy and protect, and a release process.

Requests made by a native process need no CORS. Requests made by the page of an Electron or Tauri application do, unless the native process makes them.

### F. Content Security Policy
Only for clients that run in a browser or in a web view. Every option starts from `default-src 'none'`, allows scripts from the client itself only, connections to the API only, and forbids framing, inline scripts and `eval`.
1. **Without WebAssembly**:
   * Pros: the strictest policy.
   * Cons: excludes `hash-wasm`, `precis-wasm` and Rust in the browser; leaves Argon2id in plain JavaScript.
2. **With `'wasm-unsafe-eval'`**:
   * Pros: allows WebAssembly but still forbids `eval` of JavaScript.
   * Cons: slightly wider than option 1.
3. **With Trusted Types**, on top of 1 or 2:
   * Pros: the browser blocks the most common ways of injecting scripts through the DOM; supported by all the main browsers since February 2026.
   * Cons: the framework and every library must be compatible; older browsers ignore it.

The policy can be sent as an HTTP header or written in the page. The page alone cannot forbid framing, so a web client needs the header, and therefore control over the server that delivers it.

### G. Internal architecture
ADR-002 adopts Clean Architecture for the server side only, so it does not bind the client.
1. **Clean Architecture**, as in the backend: domain, application, infrastructure and presentation, with ports for cryptography, HTTP and session.
   * Pros: consistent with the backend; every flow testable with fakes; libraries replaceable behind ports, useful if a library has to change.
   * Cons: many files and mappings for four flows.
2. **Core and thin interface**: one module without interface code holds cryptography, protocol and session; the interface only calls it.
   * Pros: isolates what matters for security with fewer layers; the interface can be replaced.
   * Cons: boundaries inside the core rely on discipline.
3. **Structure of the framework**: features, stores and components.
   * Pros: fastest start; familiar to users of the framework.
   * Cons: security logic mixes with the interface and is harder to review and to test alone.
4. **Core shared by several clients**, written once (for example in Rust) and used natively and through WebAssembly.
   * Pros: one implementation of the cryptography and of the protocol for every client.
   * Cons: bindings to build and maintain; no benefit as long as there is one client.

Whatever the choice, the session needs explicit states (anonymous, open, ended, unknown outcome of a write), because the HTTP contract gives each of them different rules.

### H. Keys and session token in memory
1. **In the process of the interface**, either in its components or in one session object of the core that never hands them out:
   * Pros: simplest. With the session object, a single place creates and discards them.
   * Cons: any code running in the process can read them; the session object is a rule of the code, not a protection.
2. **In a separate worker or process**, which performs every operation that needs them:
   * Pros: code injected in the interface cannot read the keys.
   * Cons: it can still ask the worker to use them, and can read the master password while it is typed; the messages between the two must be designed.
3. **As non-extractable Web Crypto keys** (web only):
   * Pros: the browser never reveals the Encryption Key to scripts, not even to those of the client; can be combined with 1 or 2.
   * Cons: the Master Key still passes through JavaScript or WebAssembly memory; does not cover the session token.

Erasure differs by language: Rust can overwrite the buffers it owns, but not the copies made elsewhere; in Python, JavaScript and Go it is best effort, and their strings cannot be overwritten. With two languages, the guarantee ends where a secret crosses from one to the other.

### I. Test tools
Every option loads `test-vectors.json` in the tests; the slow case can run in a separate job.

| Stack | Unit and component tests | Whole client against the real API |
|---|---|---|
| TypeScript | Vitest | Playwright, in real browsers |
| Python | pytest, already in use; Textual includes a driver for its interfaces | pytest; the test containers of the backend start PostgreSQL only, so the API must be started as well |
| Rust | `cargo test` | driven from the terminal, or a WebDriver tool for Tauri |
| Go | `go test` | driven from the terminal |

For the HTTP layer:
1. **Fake server written from the HTTP contract**: fast; can produce lost answers and unknown outcomes; may drift from the API.
2. **Real API in containers**: proves that the two work together; slower; failures are harder to provoke.
3. **Both**: covers each other's limits; two setups to maintain.

### J. Technology of the later web client
1. **The Rust core in WebAssembly, with an interface in TypeScript.**
   * Pros: the core is written once; one behaviour for every client; a second way of connecting two languages to learn.
   * Cons: the policy needs `'wasm-unsafe-eval'`; Argon2id on one thread; more build steps; data copied between the two languages.
2. **All in TypeScript**, with Web Crypto and an Argon2id library.
   * Pros: one language and the usual tools of the web; an independent second implementation, which checks the first.
   * Cons: core and protocol written twice, against the goal of writing them once; Argon2id is WebAssembly anyway, or slow; rare characters may be normalized differently from the Rust core, and the account would then not open in one of the clients.
3. **All in Rust**, with a framework such as Leptos or Dioxus.
   * Pros: one language from the core to the page; types shared without bindings.
   * Cons: smaller ecosystem and versions still before 1.0; teaches less about the technologies most web applications use; WebAssembly as in option 1.
4. **A page served by a program on the user's computer**, which uses the core natively.
   * Pros: reuses the core without WebAssembly; the code of the page does not come from a remote server, so the condition of §8 holds.
   * Cons: must be installed, so it is not a public web application; the local port must be protected from other pages and programs.

### Consistent combinations

| Combination | Gains | Costs |
|---|---|---|
| Web, TypeScript, Web Worker | no installation; opens from a link | trust in the server that delivers it; both RFC 8265 packages are little used |
| Terminal, Python | known language and tools; installed code | limited interface; no path to the browser |
| Terminal, TypeScript with Node.js | Argon2id built in; core partly reusable on the web | new toolchain; limited interface; both RFC 8265 packages are little used |
| Desktop, Python with PySide6 | known language; graphical interface | packaging; no path to the browser |
| Desktop, Tauri with a Rust core | keys out of the page; core reusable | two new languages |
| Desktop, Electron with TypeScript | one language; interface reusable on the web | large; isolation to configure |
| Terminal, Rust | most secrets stay in buffers that the client can erase; core reusable by later clients | new language; limited interface |
| Terminal in Python, web later, on a shared Rust core | cryptography and protocol written once; interface in a known language | two toolchains; bindings to maintain; no second implementation to compare with |
| Terminal, Go | one executable; simple language | new language; limited interface; several adaptations for RFC 8265 |

## Decision
**A core written in Rust, designed to be shared by every client; first a terminal client in Python, then a web client** (A4 and A6, B6, G4).

The work follows this order:
1. **Authentication**: the core and the terminal client.
2. **Vault**: the server, the core and the terminal client.
3. **Web client**: its technology, and whether it uses the core, are chosen when it starts (J).

The reasons:
* A terminal client is installed code, so a compromised API server cannot replace it: the condition of §8 holds from the first release. It also reaches the protocol, which is the difficult part, with little interface work.
* The logic that must be identical everywhere, and where an error locks users out, is written once.
* Rust can be called from Python with established tools, can run in the browser if option J1 is chosen, and can erase the buffers that the core owns.
* Learning Rust and the communication between languages is a goal of the project, which makes their cost acceptable. For a single client and without that goal, Python alone would be simpler.

### Division of work

| Part | Language | Responsibilities |
|---|---|---|
| Core | Rust | normalization, password requirements, passphrase generation, key derivation, checks on login options, content of the requests, meaning of the answers, state of the session |
| Bridge | Rust, with PyO3 and maturin | converts types and errors; no logic |
| Terminal client | Python, with Textual and `httpx` | screens, HTTP, timers, clipboard |

The three parts are separate packages under `client/`, whose README lists the folders. The client supports the Python version of the API (3.14).

* **The core performs no input or output.** It says which request to send and interprets the answer; the interface sends it. The core can then be tested without a network, and does not have to change for a browser, where requests are made differently. It takes the current time as an argument. Its only links with the system are the random number generator and the clock, which `zxcvbn` reads to time itself and to know the current year.
* **Dependencies point toward the core**: it knows neither Python nor the browser.
* **The client shares no code with `api/`**, although both use Python. The specification and the HTTP contract are their only common ground.

### The other choices
* **Libraries of the core** (C): `argon2` 0.6.0, `hkdf` 0.13.0 and `sha2` 0.11.3 for the cryptography; `getrandom` for the random numbers; `zeroize` to erase the secrets; `precis-profiles` 0.2.0, with `precis-core` 0.2.0 and `unicode-normalization` 0.1.26, for the normalization; `zxcvbn` 3.1.2 for the strength, with its own dictionaries only; the large EFF list for the passphrases, with its attribution.
* **Normalization** (C3, options 1 and 4): the core corrects the two defects of `precis-profiles`, with a few lines around its public functions. It accepts the character set of the library, and the specification changes to match it (see "Normalization").
* **Versions**: `Cargo.lock` is committed and the Rust toolchain is pinned, because both contain Unicode tables. A test compares the normalization of every code point with a stored digest, so that an update cannot change it unnoticed.
* **Strength** (C4): the core compares the integer number of guesses with the threshold, and gives the username and the name of the service as known words. `zxcvbn` explains only its lowest scores, so the core derives the reason required by ADR-012 from the patterns that the library reports.
  * *No Italian words are added.* A published list of 62,000 was tried, whole and reduced to its first 1,000 and 10,000 words. It rejected few more real passwords, because `zxcvbn` already rejected 35 of the 43 found among a million leaked ones. The whole list also rejected more random passwords, and the license of part of the data is not stated. A list can be added later without affecting existing accounts, because the estimate is not used at login.
* **HTTP** (C6): `httpx`. By default it neither follows redirects nor repeats a request, as the HTTP contract requires, and it can be tested without a network. The client sets timeouts, verifies certificates, ignores the proxy settings of the environment and logs no request. The address of the API is configurable, and plain HTTP is refused except toward the local computer, as §2 defines it.
* **Terminal interface** (C7): Textual. It already has the widgets that the vault will need, and a driver for tests. Its version is pinned, because major versions are frequent.
* **Bridge** (C8): PyO3 with maturin. Rust types become Python classes, so the session object keeps the keys in Rust. The type declarations are written by hand, so that mypy checks the calls.
* **Derivation and strength estimate** (D1, option 2): in a thread, with the lock of the Python interpreter released, so that the interface stays responsive. The estimate is normally immediate, but some passwords full of symbols take about half a second. Lanes are computed one after the other; parallel lanes are added only if the measured time requires them.
* **Memory** (D2, option 1): accounts are always created with the default parameters, and any valid parameters are accepted at login. The core supplies the working memory of Argon2id, so that it can erase it, and reserves it with a function that reports a failure instead of stopping the program. On Linux the system may still grant more memory than it has and stop the process later.
* **Delivery** (E): built from source. Publishing packages is a separate decision. The API needs no CORS until the web client exists.
* **Keys** (H, option 1): in a session object of the core. The Master Key and the Encryption Key never leave the core, which overwrites its buffers when §4.3 and §5.3 require it. The same object holds the Authentication Key and the session token, and gives them to Python only inside a request. Errors and text representations that cross the bridge never contain the input or a secret: a rejected character is reported by its position, and the interface shows it.
* **Limit of the erasure**: it covers only the buffers that the core owns. Its libraries also make copies: `precis-profiles` and `zxcvbn` free theirs without overwriting them, while `argon2` and `hkdf` leave key material on the stack, including the Master Key, even with the `zeroize` options of the crates involved. Outside the core, Textual receives the master password as it is typed, and `httpx` handles the Authentication Key in the requests and the session token, first in the login answer and then in the requests. Their copies, and those of the Python interpreter and of the TLS library, are not under the control of the client. The terminal client keeps no reference to them longer than needed, but cannot erase them.
* **Tests** (I): the core runs all the test vectors with `cargo test`, including the registration, whose salt is fixed in the vectors. The bridge never accepts a salt for a new account, so pytest covers the login through it, and drives the terminal client against a fake server and against the real API (option 3).

### Left to the web client
Its technology (J), framework, delivery and CORS (E), the Content Security Policy (F) and the use of non-extractable keys (H, option 3) are decided when it starts.

### Normalization
**The specification and the test vectors are based on RFC 8264, RFC 8265 and RFC 5893, but no longer determined by them alone.** From version 4, where they differ, the specification prevails. It describes the behaviour, not the library, so that a client without `precis-profiles` can reproduce it.

These are all the known differences between `precis-profiles` 0.2.0 and version 3 of the specification:

| Behaviour of the library | Decision | Effect on the user |
|---|---|---|
| converts to lowercase one letter at a time, so it ignores the final sigma | **corrected**: the core applies the lowercase operation of the Rust standard library to the whole text | none. Without the correction, `ΓΙΩΡΓΟΣ` and `γιωργος` would be two accounts, and the error at login would look like a wrong password |
| rejects right-to-left usernames in which a combining mark is followed by any other character, against RFC 5893 | **corrected**: the core leaves out the marks after the first character when it asks the library to check the direction | none. Without the correction, Hebrew and Arabic names with vowel marks, and ordinary names in Thaana, would be rejected |
| allows only the characters of Unicode 6.3 (2013) | **accepted**, and written in the specification | usernames with later letters, and passwords with later characters, including many emoji, are rejected when they are chosen |
| uses the joining types of Unicode 6.3 in the rule of U+200C | **accepted**, and written in the specification | practically none: 11 rare characters |
| accepts Cherokee capitals, whose lowercase was added after Unicode 6.3 and is rejected by the library itself | **always rejected**: the core checks the characters again after the mappings | Cherokee usernames in capitals are rejected, like those in lowercase |
| accepts a few texts that NFC turns into a disallowed one, as version 3 does | **rejected**: the core checks the characters again after NFC | a text that NFC turns into a disallowed one is rejected, like the same text typed in its composed form |

**Why the characters stay those of 2013.** It is the version of the official PRECIS registry and of the tables in the library. A later set would need tables of our own, to generate and maintain. A fixed set also has an advantage: a username or password accepted once is not rejected by a client with other tables. The price is paid when the username or password is chosen, with an explicit error, never at login.

**A limit that comes from the RFCs**: usernames cannot contain letters that some form of Unicode normalization always replaces, such as the Bengali U+09DF and the Thai U+0E33, even where a keyboard produces them. RFC 8264 requires it, and the specification keeps the rule. The interface reports the position of the character.

A second change is unrelated to the libraries: §2 requires TLS on every request, and now allows plain HTTP toward the local computer.

### Verification
The libraries, in the versions listed under "The other choices" and compiled with Rust 1.101.0, gave these results:

* **Keys and hashes**: `argon2`, `hkdf` and `sha2` reproduce every key and hash of the test vectors, computed with OpenSSL.
* **Normalization**: `precis-profiles` with the corrections passes every vector of version 4. On its own it fails seven of them.
  * On every Unicode code point and on 300,000 random texts, it was compared with a separate implementation of the rules and with `precis-i18n` 1.1.3, by another author. Every difference is explained by the table above, or by the different order of the checks in `precis-i18n`.
  * On the 770 right-to-left names usable for this purpose in the conformance tests that Unicode publishes for IDNA (version 16.0), the corrected direction check gives the expected result every time. The library alone fails six.
* **Strength**: `zxcvbn` rejects every `too_predictable` case without any addition. These cases are therefore easy, and do not measure how well it recognizes other passwords.

### Role of the test vectors
* **Keys and hashes** are binding. A difference is a defect of our code and is corrected.
* **Normalization** is binding from version 4 of the specification. It cannot change once accounts exist, because users would be locked out.
* **Strength estimates** may differ on borderline passwords, even between two runs of `zxcvbn` on the same password, so no expected result depends on a password close to the threshold. This affects only the choice of a password, never the login. The `too_predictable` cases and the blocklist are rules of ADR-012: if the library accepts one, the client adds entries or checks, and the vector does not change.

## Consequences
### Positive
* **One implementation of the critical logic**: a correction reaches every client that uses the core.
* **The condition of §8 holds** for the terminal client.
* **The Master Key and the Encryption Key never reach Python**, whose copies could not be erased.
* **The specification will be tested**: the core is the first implementation of the client side of the specification and of the HTTP contract.
* **The API stays independent of the client**: bearer tokens and JSON work for both clients.

### Negative / Risks
* **An error in the core reaches every client that uses it**, and no second implementation would reveal it. Only the test vectors, and the comparisons described under "Verification", check it independently.
* **The most delicate code is written in the least known language.** The compiler prevents memory errors, not errors of logic.
* **More tools**: a Rust toolchain for every developer, native modules to compile, and two sets of checks in the CI.
* **Not every secret can be erased**: the master password, the Authentication Key and the session token are copied by Textual, `httpx`, the Python interpreter, the TLS library or the libraries of the core, and those copies may stay in memory until the process ends.
* **Crash reports can show secrets**: by default Textual prints the values of local variables when it crashes. The client must disable this, and a test must prove it, because it relies on an internal method that a new version may change.
* **A client that only follows the RFCs is not compatible** on the cases listed under "Normalization". A client that does not use the core must follow the specification and pass the test vectors.
* **The corrections are our code**, and so is their maintenance. They rely on the public functions of `precis-profiles`, and are tested again at each update.
* **The estimator knows English best**: it accepts some predictable Italian passwords, such as two common words joined together or a very long single word. It also accepts famous quotations, even in English. This is the risk already stated by ADR-012; the passphrase offered by default is the main protection against it.
* **Libraries that see the master password**: their versions must be pinned and their updates reviewed, including their transitive dependencies.
* **The interface may be replaced**: a terminal is less comfortable for a vault than a page. The core is not affected.
* **The web client will depend on the server that delivers it**, which can change its code, unless it runs on the user's computer (E4 or J4). The shared core does not reduce this risk.
* **The clipboard is outside our control**: once a password is copied, other programs on the device can read it. How the terminal client copies and clears it is decided with the vault.
