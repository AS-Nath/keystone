# Architecture Decision Records

Each file records one significant decision: the context that forced it, the decision, the alternatives that were rejected, and the consequences. They give the reasoning behind the HLD, LLD, and crypto design, and are written to be quoted in the project report and viva.

## Index

| ADR | Decision | Status |
|---|---|---|
| [ADR-001](ADR-001-split-key-revocation.md) | Split-key design for meaningful revocation | Accepted |
| [ADR-002](ADR-002-android-autofill-mvp-delegate-client.md) | Android Autofill as the MVP delegate client; Chrome extension deferred | Accepted (subject to the week-2 autofill spike, OI-5) |
| [ADR-003](ADR-003-p256-over-x25519.md) | P-256 instead of X25519; minimum Android API 31 | Accepted |
| [ADR-004](ADR-004-argon2id-calibrated-parameters.md) | Argon2id with device-calibrated parameters and a hard floor | Accepted |
| [ADR-005](ADR-005-ktor-modular-monolith-backend.md) | Ktor modular-monolith backend sharing the crypto library | Accepted |
| [ADR-006](ADR-006-polling-over-fcm-for-mvp.md) | Polling instead of Firebase Cloud Messaging for the MVP | Accepted |
| [ADR-007](ADR-007-rebinding-by-reexport.md) | Re-binding after a delegate's device change by re-export | Accepted |
| [ADR-008](ADR-008-fail-closed-when-authority-unreachable.md) | Fail closed when the Authority is unreachable | Accepted |
| [ADR-009](ADR-009-json-payloads-with-padding.md) | JSON record payloads with length-hiding padding | Accepted, amended by ADR-015 |
| [ADR-010](ADR-010-owner-signs-whole-file.md) | Owner signs the whole file; embedded owner key is display-only | Accepted |
| [ADR-011](ADR-011-no-certificate-pinning-in-mvp.md) | No certificate pinning in the MVP | Accepted |
| [ADR-012](ADR-012-time-bound-keystore-authentication.md) | Time-bound Keystore authentication (10-second window) | Accepted |
| [ADR-013](ADR-013-refresh-does-not-consume-use-limit.md) | Share refreshes within the TTL do not consume the use limit | Accepted |
| [ADR-014](ADR-014-bouncy-castle-for-argon2id-and-hkdf.md) | Bouncy Castle for Argon2id and HKDF; replaces the library choice in ADR-004 | Accepted |
| [ADR-015](ADR-015-passwords-outside-json.md) | Passwords are framed outside the record JSON | Accepted |
| [ADR-016](ADR-016-secrets-in-request-bodies.md) | Secrets in request bodies are written as bytes by the client | Accepted |

## Conventions

- One decision per file, named `ADR-NNN-short-slug.md`.
- Statuses: Proposed, Accepted, Superseded by ADR-NNN, Deprecated.
- An accepted ADR is never edited to change the decision. Write a new ADR that supersedes it and update the old one's status.
- Link requirements (FR, SEC, NFR) and threat-model entries (AT) in the Related row.
- Use `0000-template.md` for new records.
