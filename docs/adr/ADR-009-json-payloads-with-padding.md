# ADR-009: JSON record payloads with length-hiding padding

| Field | Value |
|---|---|
| Status | Accepted |
| Date | 2026-12-17 |
| Deciders | Project author |
| Related | FR-020, FR-022, NFR-033; docs/04-identity-format.md section 4.4 |

## Context

Each credential is encrypted as a record. A payload format is needed that is easy to debug, allows later additions, and does not reveal the length of fields through ciphertext size. The container itself is a strict binary format (see `docs/04-identity-format.md`).

## Decision

Each record's plaintext is a **UTF-8 JSON object**, with unknown fields ignored on read. Before encryption it is padded as `u32(length) || data || zeros` to a multiple of **256 bytes**. One special **meta record** (record id of 16 zero bytes) holds the display name so that nothing descriptive is in the plaintext header.

## Alternatives Considered

- **CBOR.** More compact and deterministic, but harder to read during development. Deferred to the LLD review (FF-3).
- **Protocol Buffers.** Extra tooling for little benefit.
- **No padding.** Rejected: ciphertext length would leak password and username lengths.
- **Compression before encryption.** Rejected: compression can leak information about content; the data is tiny anyway.

## Consequences

- Positive: debuggable; forward-compatible; length leakage reduced to 256-byte buckets.
- Negative: slightly larger files (about 310 bytes per credential section); JSON parsing of decrypted data needs care with limits (16 KiB per record).
