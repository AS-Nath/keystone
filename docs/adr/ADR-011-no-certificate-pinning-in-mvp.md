# ADR-011: No certificate pinning in the MVP

| Field | Value |
|---|---|
| Status | Accepted |
| Date | 2026-12-17 |
| Deciders | Project author |
| Related | SEC-010, SEC-018, AT-05, TM-2, AR-6 |

## Context

Pinning the Authority's certificate or public key would further reduce man-in-the-middle risk (AT-05), but pins must be rotated, and a mistake can lock every client out of the service. The project is short and will be demonstrated on a controlled setup (TM-2).

## Decision

Use standard TLS 1.2 or later with full certificate validation, `cleartextTrafficPermitted="false"`, system certificate authorities only in release builds, and a restricted development CA only in a separate debug source set. Pinning is documented as a hardening step.

## Alternatives Considered

- **Pin the leaf public key.** Rejected for the MVP because of rotation risk and demo-environment changes.
- **Pin an intermediate CA.** Possible future step.

## Consequences

- Positive: lower operational risk; simpler demo environment.
- Negative: a rogue or compromised public CA could enable interception. Partly mitigated because intercepted traffic never contains `file_share`, credentials, or the full file key, and the released share is also encrypted to the device key (SEC-018).
- CI checks that release builds disallow cleartext and user-installed CAs (AR-6).
