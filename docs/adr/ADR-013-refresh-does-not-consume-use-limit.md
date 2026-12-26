# ADR-013: Share refreshes within the TTL do not consume the use limit

| Field | Value |
|---|---|
| Status | Accepted |
| Date | 2026-12-17 |
| Deciders | Project author |
| Related | FR-038, LLD 12.4; HLD ERD |

## Context

A released key share lives for the TTL (default 5 minutes). A delegate working for longer must refresh the share, which is also a fresh revocation check. If every refresh counted against a policy such as "3 unlocks", the limit would really mean 15 minutes of use.

## Decision

A request that arrives **before the previous release's TTL has ended** (`now < last_release_expires_at`) is a **refresh** and does not increment `use_count`. Only a request that starts a new session after the previous release has lapsed counts as an unlock. The limit therefore means "number of unlock sessions" (FR-038).

## Alternatives Considered

- **Count every release.** Rejected: confusing for owners; makes small limits unusable.
- **Count by wall-clock session length.** Rejected: more state, little benefit.

## Consequences

- Positive: the policy matches what owners expect; refreshes still act as revocation checks.
- Negative: a delegate who refreshes continuously keeps a single session open indefinitely until expiry or revocation. This is intended: the owner controls duration with the expiry and the kill switch.
- Schema: `delegation.last_release_expires_at`.
