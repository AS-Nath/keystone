# ADR-004: Argon2id with device-calibrated parameters and a hard floor

| Field | Value |
|---|---|
| Status | Accepted |
| Date | 2026-12-17 |
| Deciders | Project author |
| Related | FR-010, SEC-002, NFR-001, AT-10; docs/03-crypto-design.md section 4.2 |

## Context

The vault key is protected by a key derived from the owner's master password. Offline guessing against a stolen vault header is the main attack on this layer (AT-10). Parameters must be strong but must also derive within 1.5 s on a mid-range phone (NFR-001). A header that an attacker can edit must not allow a downgrade to weak parameters.

## Decision

Use **Argon2id** (libsodium) with defaults of 64 MiB memory, 3 iterations, parallelism 1, a 16-byte random salt, and a 32-byte output. On first use the app **calibrates** iterations to about 500 ms on that device. Parameters are stored in the vault header and bound into the AAD of the key-wrapping encryption, so any change to them is detected. The code never accepts parameters below **32 MiB and 2 iterations**, including when read from a header.

## Alternatives Considered

- **PBKDF2.** Rejected: not memory-hard; weaker against GPU and ASIC attacks.
- **scrypt.** Acceptable, but Argon2id is the current recommendation and has published test vectors (RFC 9106).
- **Fixed parameters for all devices.** Rejected: too slow on weak phones or too weak on strong ones.

## Consequences

- Positive: strong, memory-hard derivation; tamper-evident parameters; upgradable (the vault is re-wrapped when the owner next enters the password).
- Negative: depends on a libsodium binding (risk AR-2, CD-1); calibration must be validated on real hardware (CD-5).
- A forgotten master password cannot be recovered (H-5).
