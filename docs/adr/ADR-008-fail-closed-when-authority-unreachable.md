# ADR-008: Fail closed when the Authority is unreachable

| Field | Value |
|---|---|
| Status | Accepted |
| Date | 2026-12-17 |
| Deciders | Project author |
| Related | NFR-010, D8, FR-032; docs/03-crypto-design.md section 5.3; LLD 12.4 |

## Context

Unlocking requires a key share from the Authority (ADR-001), so the system has an availability dependency. When the Authority cannot be reached, the client could either allow cached access or deny.

## Decision

The client **fails closed**. Without a successful Authority response, no unlock happens, and no key material is used beyond its TTL. Denials returned by the Authority are **uniform** in status, body, and timing class regardless of cause. The specific cause is recorded only in the audit log.

## Alternatives Considered

- **Offline grace period with cached shares.** Rejected: contradicts the revocation guarantee; the exposure window would grow from the TTL to the grace period.
- **Fail open for low-value accounts.** Rejected: adds a policy dimension and an attack path.

## Consequences

- Positive: revocation guarantees hold; behaviour is simple to explain and test.
- Negative: no unlocking without connectivity; a server outage blocks delegates. Accepted as the trade-off, communicated with a clear network error message.
- Uniform denials stop a delegate learning whether a delegation is revoked, expired, or suspended.
