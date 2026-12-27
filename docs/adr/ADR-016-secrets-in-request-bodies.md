# ADR-016: Secrets in request bodies

| Field | Value |
|---|---|
| Status | Accepted |
| Date | 2026-12-27 |
| Deciders | Project author |
| Related | SEC-013; LLD section 6 |

## Context

The register, login and create-delegation requests carry an account password or an authority share. Ordinary
serialisation would put each in an immutable `String` that cannot be wiped.

## Decision

The app writes these bodies with `SecretBodies`: the non-secret fields are serialised by the library and the
secret is appended to the bytes, escaped by hand. The Authority reads them with the ordinary classes, holds the
`String` only while handling the request, and never logs it.

## Alternatives Considered

- **`String` on both sides.** Rejected: simpler, but leaves secrets on the phone's heap.
- **A wipeable reader on the server too.** Rejected for now: it means parsing secrets with our own code. The
  server receives these values by design, and its process memory is inside the trust boundary.

## Consequences

- Positive: the app creates no `String` for the account password or the authority share.
- Negative: the server does, and TLS and HTTP layers on both sides keep copies that cannot be wiped.
- Obligation: the HTTP client must send the byte array as is, and signed operations must sign those same bytes.
