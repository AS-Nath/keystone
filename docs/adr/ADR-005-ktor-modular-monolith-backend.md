# ADR-005: Ktor modular-monolith backend sharing the crypto library

| Field | Value |
|---|---|
| Status | Accepted |
| Date | 2026-12-17 |
| Deciders | Project author |
| Related | D5, D7, NFR-030, NFR-032; HLD sections 4, 5.2, 12 |

## Context

The Authority must verify ECDSA signatures and perform ECIES encryption to device keys, while the Android client performs the matching operations. Any disagreement over byte layouts or context strings would be a serious bug. The project has one developer and one semester (D7).

## Decision

Build the Authority in **Kotlin with Ktor and PostgreSQL**, as a **modular monolith** with strict internal service boundaries. `core/crypto`, `core/identity-format`, and `core/protocol` are pure Kotlin/JVM libraries shared by the Android app and the backend.

## Alternatives Considered

- **Node.js with Express.** Rejected: no code sharing with the app; the crypto and signing strings would be written twice.
- **Spring Boot.** Rejected: heavier configuration for a small service.
- **Microservices.** Rejected: operational overhead with no benefit at this scale.
- **Serverless functions.** Rejected: the revocation transaction and rate limiting are simpler with one process and one database.

## Consequences

- Positive: one language; shared tested libraries; end-to-end protocol tests run on the JVM with the real service classes.
- Negative: a single instance is a single point of failure (accepted; the failure mode is deny, see ADR-008); some JVM hosting cost.
- The structure allows splitting later if needed.
