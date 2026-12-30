# Babylon Test Vectors

[`test-vectors.json`](test-vectors.json) holds inputs and expected results for the client side of the [Cryptographic Specification](cryptographic-specification.md), version 5, which changes no value of version 4. A client loads it in its tests, to prove that it derives the same values as every other client. References such as §4.2 point to the specification.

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

- **Predictable passwords**: the cases show that a client has the check, not that the check is strong. The estimator chosen by [ADR-013](adr/ADR-013-adoption-of-client-stack.md) rejects all of them without any addition.
- **Slow cases**: a case with `slow` set to `true` needs 1 GiB of memory.
- **Characters**: the cases are examples. They do not reveal every change in the Unicode tables of a library.

## Differences from the RFCs and from version 3

The normalization is based on RFC 8264, RFC 8265 and RFC 5893, but the specification prevails over them (§1.1). A library that follows the RFCs, or that passed the vectors of version 3, can therefore fail some cases. No result of version 3 has changed: version 4 fixes points that it left open or that its cases did not cover.

| Point | Cases | Before version 4 | Version 4 |
|---|---|---|---|
| Characters added after Unicode 6.3 | `letter-after-unicode-6.3`, `cherokee-small`, `emoji-after-unicode-6.3` | accepted by clients with recent Unicode tables | rejected |
| Letters whose lowercase was added after Unicode 6.3 | `cherokee-capital` | accepted by clients with recent Unicode tables | rejected |
| Joining types | `non-joiner-unicode-6.3` | rejected by clients with recent Unicode tables | accepted, with the properties of Unicode 6.3 |
| Usernames that NFC turns into a disallowed text | `middle-dot-after-nfc` | accepted | rejected, like the same text typed in its composed form |
| Passwords that NFC turns into a disallowed text | `greek-ano-teleia` | accepted | rejected, like `middle-dot-out-of-context` |
| Final sigma after U+0295 | `final-sigma-unicode-17` | U+03C2 or U+03C3, depending on the Unicode version | U+03C3 |

Other new cases have the result that version 3 already required, but common libraries get them wrong: `hebrew-vowel-points`, `arabic-shadda` and `thaana`. `precis-profiles` 0.2.0 rejects them and also fails `final-sigma`; ADR-013 says how the client corrects it.

## How the values were computed

- **Normalization**: written by hand from the specification, then compared with two implementations of the rules: one written for this purpose, and `precis-i18n` 1.1.3, which differs only where §1.1 does and where it checks the characters after the mappings alone.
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
