# ADR-006: Polling instead of Firebase Cloud Messaging for the MVP

| Field | Value |
|---|---|
| Status | Accepted |
| Date | 2026-12-17 |
| Deciders | Project author |
| Related | FR-060, FR-061, AR-4; HLD section 12 |

## Context

The owner's app would benefit from push notifications for approval requests and state changes. FCM adds an external dependency, a Google project, device token management, and a privacy consideration. The MVP does not require per-unlock approval, which is a stretch goal (FR-060, FR-061).

## Decision

The MVP uses **in-app refresh and WorkManager polling** for delegation state and audit events. FCM and owner approval are stretch goals, kept behind interfaces (`ApprovalStrategy`, `NotificationChannel`) so they can be added without restructuring. A notification must never itself constitute approval (FR-061).

## Alternatives Considered

- **FCM from the start.** Rejected for scope reasons.
- **Persistent WebSocket connection.** Rejected: battery cost and extra server complexity.

## Consequences

- Positive: fewer moving parts; no third-party service; easier testing.
- Negative: owners see state changes with a delay; no instant alert when a delegate unlocks.
- Revisit if the stretch features are started.
