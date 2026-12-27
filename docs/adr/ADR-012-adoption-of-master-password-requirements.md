# ADR-012: Authentication - Master Password Requirements

## Status
Accepted. Amended by **ADR-013**: the set of allowed characters is fixed.

## Context
Every key of a user derives from the master password (ADR-006). The Cryptographic Specification fixes how the password is normalized and stretched, but only an empty password is rejected: a client that accepts `a` conforms to it.

Some attackers can test guesses offline, where rate limiting does not apply:
* whoever holds both the database and `auth_pepper`;
* a compromised running server, or whoever observes a request over broken TLS: both see the Authentication Key (ADR-010);
* possibly, once encrypted vaults are stored, whoever holds the database alone: a guess that decrypts a vault is confirmed without `auth_pepper`.

Argon2id makes each guess expensive, but no KDF protects a password that is among the first guesses. The strength of the master password is then the only defense of the vault.

Constraints:
* **The server cannot help**: it never receives the password, its length or any property of it (ADR-001), so only the client can enforce a requirement.
* **The password is the only factor**, and there is no account recovery.
* **Different clients must agree on which passwords can be used to log in**: a password accepted by one client and rejected by another locks the user out.

## Considered Options

### A. Minimum length
1. **8 characters**: familiar, but NIST SP 800-63B-4 (§3.1.1.2) allows it only when the password is one of several factors.
2. **12 characters**: a common compromise, but below the minimum of the same guideline for a password used alone.
3. **15 characters**: the minimum of the same guideline for a password that is the only factor. Longer to type, which pushes toward passphrases.

### B. Protection against predictable passwords
Length alone accepts `passwordpassword`.
1. **Composition rules** (upper case, digits, symbols): the guideline forbids them. Users satisfy them in predictable ways, such as a capital first letter and a final `1!`.
2. **Local blocklist alone**: the client rejects the entries of a list of common passwords. Deterministic and easy to explain, and required by the guideline, but few common passwords reach 15 characters, and a small variation escapes the list.
3. **Online breach check** (for example, a hash-prefix query to a public service): a much larger list, but it discloses part of a hash of the master password, and the moment it is chosen, to a third party.
4. **Local strength estimator** (for example, zxcvbn): estimates how many guesses an attacker needs, recognizing common passwords, words, names, dates, repetitions, keyboard sequences and character substitutions. Adds a dependency, and its result is an estimate that may differ between libraries.
5. **Estimator written for this project**: no dependency, but a reliable estimate needs dictionaries and a model of how attackers combine patterns. A mistake would silently present a weak password as strong.

### C. Help in choosing a password
1. **None**: the user invents a password, usually following predictable habits.
2. **Generated passphrase**: words drawn at random from a public list. Its strength is computed, not estimated, and it is easier to remember and type than random characters.

### D. A second secret
A random key generated on the device and mixed into the derivation would protect even a weak password. It also changes the key derivation, must be moved to every new device, must be stored by a web client in the browser and, without account recovery, is one more thing whose loss destroys the vault.

## Decision
The client applies these rules where a master password is chosen, at registration and at credential rotation:

- **At least 15 characters** (A3). A character is a Unicode code point of the password *after* the normalization of the Cryptographic Specification (§4.1), so that the count does not depend on the device or on the programming language.
- **A generated passphrase is offered by default** (C2): six words, separated by spaces, each drawn independently and uniformly by a cryptographically secure random number generator from a public list of at least 7,776 distinct words, each of at least three characters and without spaces. This gives about 77 bits, even against an attacker who knows the list. The user may ask for another one or choose their own password.
- **A password chosen by the user must need at least 10^14 estimated guesses** (B4), according to an established strength estimator that runs on the device. The estimator receives the username and the name of the service as known words. It may evaluate only the beginning of a very long password, while the key always derives from all of it. A generated passphrase accepted without changes does not need the estimate.
- **The blocklist is part of the estimator** (B2 within B4). The guideline requires comparing the whole password with a list of common passwords. The dictionaries of the estimator must include such a public list, and a password equal to an entry, ignoring case, is always rejected, whatever its estimate. The client may add entries. The estimator also recognizes variations and combinations of the entries, which a list alone misses.
- **No composition rules and no periodic change.**
- **No maximum and no truncation.** Every character counts toward the derived key. A client that cannot process a password says so and never shortens it.
- **Specific feedback.** When a password is rejected, the client says which rule failed and how to fix it:

  | Reason | What the user is told |
  |---|---|
  | empty | a password is required |
  | character not allowed | which character, or its position if it is invisible |
  | too short | how many characters are missing |
  | too predictable | what makes it easy to guess, such as being a common password, a common word, a repetition, a keyboard sequence or the username |

  Rules are checked in this order. The client also warns that a lost master password cannot be recovered.
- **Nothing leaves the device.** The password, its strength and the reason of a rejection are never sent or logged.

At login the client applies the normalization alone, so that a later change of the rules never locks out an existing user.

**The threshold.** At an assumed 10,000 guesses per second, 10^10 guesses, where the highest score of zxcvbn starts, take about 12 days; 10^14 take about 300 years. The rate is an illustration, not a measurement.

**The library** and its version are chosen with the client stack. Two clients may disagree on a borderline password, but the difference affects only which new passwords are accepted, never who can log in.

**The second secret** (D) is not adopted now. It is left to the decision on vault encryption, which should settle it before real vaults exist, because adding it later requires migrating them.

## Consequences
### Positive
* **A floor for every vault**: short, common and patterned passwords, which an offline attack tries first, are excluded.
* **The easiest choice is a strong one**: accepting the proposal gives a known strength.
* **No disclosure**: the checks run on the device and need no network.
* **No lockout by policy**: the rules can change without affecting existing users.
* **No change to the API or to the key derivation.**

### Negative / Risks
* **Not enforceable**: a modified or faulty client can register any password, and the server cannot detect it.
* **The estimate can be wrong**: a predictable password that the estimator does not recognize, such as a quotation in a language missing from its dictionaries, may be accepted.
* **Characters added after Unicode 6.3 (2013)**, including many emoji, are rejected when the password is chosen. Because the set is fixed (ADR-013), a password accepted once stays accepted by later clients.
* **A new dependency handles the master password**: its version must be pinned and its updates reviewed.
* **More friction**: a long password is typed again after every reload and every timeout (ADR-011).
