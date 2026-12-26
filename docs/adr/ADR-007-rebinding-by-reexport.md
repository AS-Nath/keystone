# ADR-007: Re-binding after a delegate's device change by re-export

| Field | Value |
|---|---|
| Status | Accepted |
| Date | 2026-12-17 |
| Deciders | Project author |
| Related | FR-033, FR-073, OI-4, CD-2; docs/03-crypto-design.md section 5.6; HLD section 7 |

## Context

A delegate who gets a new phone has a new device key, so the old `file_share` wrapping cannot be opened. Options were to let the delegate recover access themselves, to have the owner re-wrap the existing share, or to re-export. Self-service recovery would let "stolen phone plus email access" bypass the owner (OI-4).

## Decision

When a delegate registers a **replacement** device, their active delegations become `suspended` and cannot unlock. The owner must issue a **new delegation** by re-exporting a new file with a fresh `file_id`, fresh shares, and a fresh pairing code. The old delegation is revoked and its authority share deleted. Registering an additional device without declaring a replacement suspends nothing.

## Alternatives Considered

- **Delegate self-service recovery.** Rejected: weakens owner control.
- **Owner re-wraps the existing `file_share`.** Rejected: the owner does not retain old shares, and keeping them would add a secret store on the owner device.
- **Automatic re-binding on the server.** Rejected: the server cannot access `file_share`.

## Consequences

- Positive: all key material rotates on every re-bind; the owner stays the sole authority; no per-file secrets to store.
- Negative: the delegate needs a new file; slightly more work for the owner.
- State machine: `suspended` can only move to `revoked` or `expired`.
