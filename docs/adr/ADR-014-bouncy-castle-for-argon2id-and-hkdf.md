# ADR-014: Bouncy Castle for Argon2id and HKDF

| Field | Value |
|---|---|
| Status | Accepted |
| Date | 2026-12-26 |
| Deciders | Project author |
| Related | SEC-002, SEC-016, NFR-001, NFR-030, CD-1; supersedes the library choice in ADR-004 |

## Context

`core/crypto` is a pure JVM module shared by the Android app and the Authority. ADR-004 named libsodium,
whose Android binding does not suit a module that also runs on the server. The test plan requires the
RFC 9106 Argon2id vector (TC-CRY-02), which uses four lanes, a secret and associated data. libsodium's
password hashing API exposes none of these.

## Decision

Use Bouncy Castle (`bcprov-jdk18on`) for Argon2id and HKDF, and JCA for AES-256-GCM. All other decisions in
ADR-004 (Argon2id, calibration and the floor) stand. Upper limits are added so that an edited vault header
cannot demand unbounded memory or time.

## Alternatives Considered

- **libsodium bindings for each platform.** Rejected: two code paths and a native dependency.
- **Tink.** Rejected: it does not provide Argon2id as a password KDF.

## Consequences

- Positive: one implementation on both platforms, and the published vector runs in CI.
- Negative: pure Java Argon2 is slower than native code. Calibration must be checked on a real phone (CD-5).
