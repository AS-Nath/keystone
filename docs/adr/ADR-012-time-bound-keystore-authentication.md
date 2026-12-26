# ADR-012: Time-bound Keystore authentication (10-second window)

| Field | Value |
|---|---|
| Status | Accepted |
| Date | 2026-12-17 |
| Deciders | Project author |
| Related | FR-041, SEC-008, AT-06, AT-07; LLD section 4.1; docs/03-crypto-design.md section 5.3 |

## Context

FR-041 requires a fresh local authentication before every unlock. The preferred mechanism is to bind each Keystore operation to a `BiometricPrompt.CryptoObject`. On Android 12 to 14, `CryptoObject` does not support `KeyAgreement`, which the unlock protocol needs for ECDH (ADR-003).

## Decision

Keystore keys use `setUserAuthenticationRequired(true)` with a **10-second validity window** (`BIOMETRIC_STRONG` or device credential). The app calls `BiometricGate.authenticate()` immediately before each unlock, and the following signing and key-agreement operations succeed for 10 seconds. If the window has expired, the Keystore wrappers throw `UserAuthRequired` and the app prompts again.

## Alternatives Considered

- **Per-operation `CryptoObject` for signing only.** Does not cover ECDH.
- **Authentication per Keystore use without a window.** Not supported for key agreement on these API levels.
- **Software-held agreement key.** Rejected for the reasons in ADR-003.

## Consequences

- Positive: same security rule (a fresh local authentication gates each unlock) with only a short extra window; works on all supported devices.
- Negative: for up to 10 seconds after authentication, a malicious app with code execution inside the process could use the keys; this is inside the accepted limits of the threat model (ADR-001, SEC-017).
- Test: TC-SEC-07 confirms operations fail outside the window.
