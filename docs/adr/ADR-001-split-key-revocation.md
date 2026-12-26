# ADR-001: Split-key design for meaningful revocation

| Field | Value |
|---|---|
| Status | Accepted |
| Date | 2026-12-17 |
| Deciders | Project author |
| Related | BO-2, BO-3, FR-034, FR-037, SEC-005 to SEC-007, SEC-011; docs/03-crypto-design.md sections 4.3, 5; docs/02-threat-model.md AT-01 to AT-03 |

## Context

An `.identity` file is portable and may be copied, leaked, or kept forever. A completely offline encrypted file cannot be revoked: anyone holding the file and its key can decrypt it for as long as they like. The kill switch (BO-2, FR-034) is the central feature of the product, so revocation must actually stop access. At the same time the Authority server must not be able to read credentials (BO-3, SEC-005 to SEC-007).

## Decision

The per-file key is derived from two independent random 256-bit shares:

```
FK = HKDF-SHA256(salt = file_id, ikm = file_share || authority_share)
```

- `file_share` is stored in the `.identity` file, wrapped (ECIES) to the delegate's device public key.
- `authority_share` is stored by the Authority, encrypted at rest, and released only to the authenticated delegate device while the delegation is `active`.
- Revocation means the Authority deletes the stored share. The file then becomes permanently undecryptable.
- The Authority never holds `file_share` and therefore can never derive FK on its own.

## Alternatives Considered

- **Pure offline file (no server share).** Rejected: revocation impossible.
- **Server holds the full vault key.** Rejected: server could read all credentials; violates server blindness.
- **Shamir secret sharing, 2-of-3.** Rejected for the MVP: adds complexity without benefit for a two-party split. Remains an option if a recovery or successor feature is built.
- **Periodically re-encrypting the file.** Rejected: requires redistributing files and still leaves old copies valid.

## Consequences

- Positive: revocation is real for all future unlocks; a leaked file alone is useless; a database dump alone is useless.
- Negative: unlocking needs network access to the Authority (see ADR-008); availability of the Authority matters.
- Residual risk: a key released before revocation stays usable until its TTL expires (default 5 minutes, SEC-011). A delegate who already extracted a credential cannot be stopped (SEC-017).
- Every file requires a server record, so the Authority is a required component, not optional.
