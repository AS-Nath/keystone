# ADR-010: Owner signs the whole file; embedded owner key is display-only

| Field | Value |
|---|---|
| Status | Accepted |
| Date | 2026-12-17 |
| Deciders | Project author |
| Related | FR-025, FR-026, SEC-019, CD-4; docs/04-identity-format.md sections 4.2, 4.5, 6.2 |

## Context

A delegate needs to detect a tampered file at import, before using any key. AEAD protects each record, but the section structure, record count, and wrapped share also need integrity, and a downgrade to an old format version must be detectable. An earlier plan signed a separate manifest of record hashes.

## Decision

The owner's device signing key signs `"keystone/v1/file" || (all bytes before the SIGNATURE section)`. The signature covers the preamble, every section header and payload, and any non-critical sections. The owner's public key is embedded in the file **for display only**. The trust anchor is the owner's key **registered at the Authority**, and the file is rejected if the embedded key differs.

## Alternatives Considered

- **Manifest of record hashes.** Superseded: signing the whole byte stream is simpler and stronger.
- **Trust the embedded key.** Rejected: anyone could forge a file with their own key.
- **No signature, rely on AEAD only.** Rejected: structure and downgrade tampering would go unnoticed until decryption, and no authenticity of the owner.

## Consequences

- Positive: tamper detection before any decryption; owner authenticity; downgrade protection.
- Negative: import needs one Authority lookup for the owner's registered key (an online step); Android signatures are DER and must be converted to the fixed 64-byte form.
