# Babylon Test Vectors

[`test-vectors.json`](test-vectors.json) holds inputs and expected results for the client side of the [Cryptographic Specification](cryptographic-specification.md), version 3. A client loads it in its tests, to prove that it derives the same values as every other client. References such as §4.2 point to the specification.

All credentials are made up. They must never be used for a real account.

## Format

- The file is plain ASCII. Other characters are written as JSON escapes, such as `\u0301`, so that no editor can normalize them by mistake. A parsed string is the exact input.
- Keys and salts are lowercase hexadecimal. A field ending in `_base64`, and every field of a request body or an API answer, is Base64 as sent to the API (§1).
- Each case has an `id` and a `why`. A missing or `null` reason means accepted.

| List | A client checks that |
|---|---|
| `usernames` | `input` becomes `normalized` (§3.1) and then `username_hash` (§3.2), or is rejected for `reason` |
| `passwords` | `input` becomes `normalized` (§4.1), or is rejected. `login_reason` applies the normalization alone; `choice_reason` adds the requirements for a new password. `length` counts code points after normalization |
| `derivations` | the normalized password `password_id`, with the salt and the parameters, gives each of the three keys (§4.2, §4.3) |
| `login_options` | an answer with a `reason` is refused before the KDF runs (§4.2) |
| `end_to_end` | what the user types gives the exact bodies sent to the [HTTP API](http-contract.md) |

The reasons are labels of this file, not codes of the API. For a password they follow the order of [ADR-012](adr/ADR-012-adoption-of-master-password-requirements.md): `empty`, `disallowed_character`, `too_short`, `too_predictable`. For a password with more than one problem, the file gives the first.

## Limits

- **Predictable passwords**: the expected results follow from ADR-012, but they have not yet been run against the estimator proposed by [ADR-013](adr/ADR-013-adoption-of-client-stack.md). The cases show that a client has the check, not that the check is strong.
- **Slow cases**: a case with `slow` set to `true` needs 1 GiB of memory.
- **Unicode version**: the cases use only characters that have been in Unicode for years. They do not cover characters added recently.

## How the values were computed

- **Normalization**: written by hand from RFC 8265, then compared with a separate implementation of the rules.
- **Keys and hashes**: computed with the OpenSSL 3.5 command line, without any code of the API or of a client. HKDF and SHA-256 were also computed with the Python standard library.
- **Argon2id**: computed with OpenSSL only, after checking that it reproduces the vector of RFC 9106 §5.3.

To repeat a derivation, with every value in hexadecimal:

```sh
# Master Key
openssl kdf -keylen 32 -kdfopt hexpass:<normalized password in UTF-8> -kdfopt hexsalt:<salt> \
  -kdfopt memcost:65536 -kdfopt iter:3 -kdfopt lanes:4 ARGON2ID

# Encryption Key; the Authentication Key uses the label babylon/authentication-key/v1
openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt hexkey:<Master Key> \
  -kdfopt info:babylon/encryption-key/v1 HKDF

# Username hash
printf 'babylon/username/v1\0%s' '<normalized username>' | openssl dgst -sha256 -binary | openssl base64
```
