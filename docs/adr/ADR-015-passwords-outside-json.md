# ADR-015: Passwords are framed outside the record JSON

| Field | Value |
|---|---|
| Status | Accepted |
| Date | 2026-12-27 |
| Deciders | Project author |
| Related | SEC-013, FR-046; amends ADR-009; docs/04-identity-format.md section 4.4 |

## Context

SEC-013 requires secrets to be held in wipeable buffers. With the password as a JSON field, the JSON library
creates an immutable `String` for it, which cannot be zeroed. Decoding a file left every password on the heap.

## Decision

A record's plaintext is `u16(secret_len) ‖ secret ‖ JSON`, then padded as before. The password is the secret
and does not appear in the JSON. The meta record has `secret_len` 0. No file in the old layout has been
released, so the format version stays 1.0.

## Alternatives Considered

- **Keep the JSON field.** Rejected: it breaks SEC-013.
- **A custom JSON reader that fills a byte array.** Rejected: hand-written parsing of secrets is easy to get wrong.
- **A binary encoding for the whole payload.** Rejected: more change than needed, and it gives up ADR-009's
  forward compatibility for the descriptive fields.

## Consequences

- Positive: decoding creates no `String` holding a password.
- Negative: wiping is still best-effort. The JVM and platform APIs can keep copies, and autofill must hand the
  password to Android.
