# Keystone: Cryptographic Design

| Field | Value |
|---|---|
| Document ID | KS-DOC-03 |
| Version | 0.2 (draft) |
| Status | Draft for review |
| Depends on | `01-SRS.md` (v0.2), `02-threat-model.md` |
| Resolves | SRS OI-1; threat model TM-3, TM-4 |
| Consumed by | `04-identity-format.md`, `HLD.md`, `LLD.md`, `05-test-plan.md` |

---

## 1. Design Principles

1. **No custom cryptography.** Only standard primitives from vetted libraries (SEC-016).
2. **The server is blind.** The Authority holds at most one share of a file key, never a credential (SEC-005, SEC-006, SEC-007).
3. **The file is insufficient alone.** Decryption needs the file, the Authority's share, and the delegate's device key. This is what makes the kill switch real.
4. **Key separation.** Every key has one purpose and is derived with a distinct context string.
5. **Authenticated encryption everywhere.** Nothing is decrypted before its authentication tag verifies.
6. **Keys live in RAM only when in use.** Nothing derived is persisted (FR-043).
7. **Crypto is a standalone module** with no Android UI dependencies, tested with published vectors (NFR-030, NFR-031).

## 2. Primitives

| Purpose | Primitive | Library |
|---|---|---|
| Password hashing and key derivation | Argon2id | libsodium (via a Kotlin binding such as `lazysodium-android`) |
| Authenticated encryption | AES-256-GCM | Google Tink (`AesGcmJce`) or `javax.crypto` with strict wrappers |
| Key derivation from high-entropy input | HKDF-SHA-256 (RFC 5869) | Tink or a minimal audited implementation |
| Key agreement (delegate wrapping) | ECDH on P-256 | Android Keystore (`PURPOSE_AGREE_KEY`) |
| Signatures (challenges, file signing) | ECDSA P-256 with SHA-256 | Android Keystore |
| Hashing | SHA-256 | JCA |
| Keyed hashing (pairing code at rest) | HMAC-SHA-256 | JCA |
| Randomness | `SecureRandom` (Android) / `randombytes_buf` (libsodium) | Platform |

## 3. Key Algorithm Decision: P-256 instead of X25519

The earlier plan referred to X25519 key wrapping. This design uses **P-256 ECDH** instead.

**Reason:** the Android Keystore supports hardware-backed, non-exportable ECDH key agreement for P-256 from API 31. Native X25519 in the Keystore is available only from API 33 and is less consistently hardware-backed. The alternative, a software X25519 key stored encrypted under a Keystore AES key, would be exportable in memory at use, which weakens SEC-008.

**Consequences:**

- Minimum SDK is raised to **API 31 (Android 12)**. SRS and vision document have been updated.
- The same Keystore key type (EC P-256) serves signing and key agreement, which simplifies the design. Two separate keys are still generated, one per purpose (principle 4).
- P-256 is universal, so non-Android clients (the stretch Chrome extension, via WebCrypto) can implement the same format.

This decision should be recorded as `docs/adr/ADR-003-p256-over-x25519.md`.

## 4. Key Hierarchy

```mermaid
flowchart TB
    MP[Master password<br/>owner's memory]
    MP -->|Argon2id, salt_v| KEK[KEK<br/>key-encryption key]
    KEK -->|AES-256-GCM wrap| VK[Vault key VK<br/>random 256-bit]
    BK[Keystore AES key<br/>biometric-gated] -->|AES-256-GCM wrap| VK
    VK -->|HKDF, per record| RK[Record keys<br/>local Room records]

    subgraph Export[Per .identity file]
        FS[file_share<br/>random 256-bit]
        AS[authority_share<br/>random 256-bit]
        FS --> IKM[IKM = file_share ‖ authority_share]
        AS --> IKM
        IKM -->|HKDF, salt = file_id| FK[File key FK]
        FK -->|HKDF, per record| FRK[Record keys<br/>file records]
    end

    DK[Delegate device key<br/>EC P-256, Keystore] -->|ECDH + HKDF| WK[Wrap key]
    WK -->|AES-256-GCM| WFS[wrapped file_share<br/>stored in file]
    FS -.-> WFS

    SK[Server key<br/>Authority only] -->|AES-256-GCM| EAS[encrypted authority_share<br/>stored at Authority]
    AS -.-> EAS
```

### 4.1 Owner-side keys

| Key | Size | Origin | Stored | Purpose |
|---|---|---|---|---|
| Master password | n/a | Owner | Nowhere | Root secret for the vault |
| `salt_v` | 16 B | Random at vault creation | Vault header (plaintext) | Argon2id salt |
| KEK | 256 bit | Argon2id(master password, `salt_v`) | Never (RAM only) | Unwraps VK |
| VK (vault key) | 256 bit | Random at vault creation | Wrapped twice (see below) | Encrypts all local credentials |
| Biometric wrap key | 256 bit | Generated in Android Keystore | Keystore, non-exportable, requires user authentication | Allows biometric unlock of VK |
| Owner signing key | P-256 | Keystore | Keystore, non-exportable | Signs challenges and exported files |

VK is stored in two wrapped forms: under KEK (for master-password unlock) and under the Keystore biometric key (for biometric unlock). The Keystore key is configured with `setUserAuthenticationRequired(true)` and `setInvalidatedByBiometricEnrollment(true)`, so adding a fingerprint invalidates biometric unlock and forces master-password entry. This satisfies FR-015.

**Master password change:** only the wrapped VK under the KEK is re-created (new salt, new KEK). VK and all records stay untouched.

**Forgotten master password:** unrecoverable by design. The vision document states there is no server-side recovery, because the Authority holds no vault material. The app must warn the owner at creation.

### 4.2 Argon2id parameters (resolves OI-1)

| Parameter | Value | Note |
|---|---|---|
| Memory | 64 MiB | Above the OWASP minimum configurations; fits mid-range phones |
| Iterations | 3 | |
| Parallelism | 1 | Predictable cost on mobile |
| Salt | 16 random bytes | Per vault |
| Output | 32 bytes | |

These are the **default**. The app benchmarks Argon2id on first run and raises iterations until derivation takes about 500 ms on that device, within the NFR-001 limit of 1.5 s. The chosen parameters are written into the vault header so they can be upgraded later (the vault is re-wrapped when the owner next enters the password).

**Floor:** the app never accepts parameters below 32 MiB / 2 iterations, even when reading a modified header. Otherwise an attacker could weaken the parameters.

### 4.3 Per-file keys

For each exported `.identity` file:

```
file_share       = random(32)
authority_share  = random(32)
file_id          = random(16)
FK               = HKDF-SHA256(
                       salt = file_id,
                       ikm  = file_share ‖ authority_share,
                       info = "keystone/v1/file-key",
                       L    = 32)
```

- Each share is uniformly random and independent. With only one share, FK is computationally indistinguishable from random. Both are required (SEC-006).
- **FK is fresh for each file**, even for the same vault and the same delegate (FR-023). Revoking one file therefore never affects others.
- The VK is **never** placed in a file. Files hold copies of selected credentials, re-encrypted under FK. This is what makes subsets safe (FR-022).

### 4.4 Record encryption

Both the local vault and exported files encrypt each credential record separately:

```
record_key = HKDF-SHA256(salt = "", ikm = K, info = "keystone/v1/record" ‖ record_id, L = 32)
nonce      = random(12)
ciphertext ‖ tag = AES-256-GCM(record_key, nonce, plaintext, AAD)

AAD (local)  = "KSV1" ‖ vault_id ‖ record_id ‖ version_major ‖ version_minor
AAD (file)   = "KSF1" ‖ file_id  ‖ record_id ‖ version_major ‖ version_minor
```

Where `K` is VK for local records and FK for file records.

**Why per-record keys:** A fresh key per record means the 96-bit random-nonce collision bound (about 2^32 messages per key) is never approached. Binding `record_id` and `file_id` in the AAD prevents an attacker from swapping or moving records between files or positions (AT-09).

## 5. Delegation Protocol

### 5.1 Grant: owner to delegate

```mermaid
sequenceDiagram
    autonumber
    participant O as Owner app
    participant A as Authority
    participant D as Delegate app

    O->>A: lookup delegate by email
    A-->>O: delegate_id, device public key (P-256), fingerprint
    Note over O: Owner generates file_share, authority_share, file_id,<br/>derives FK, encrypts selected records
    Note over O: Generates pairing code (8 chars, 15 min validity)
    O->>O: wrapped_file_share = ECIES(delegate_pub, file_share)
    O->>O: signature = ECDSA(owner_signing_key, file header ‖ manifest ‖ record hashes)
    O->>A: create_delegation(file_id, delegate_id, policy,<br/>Enc_server(authority_share), HMAC(pairing code))
    A-->>O: delegation_id (state = pending)
    Note over O: Writes .identity file via Storage Access Framework
    O-->>D: .identity file (any channel)
    O-->>D: pairing code (separate channel, spoken or in person)
```

**ECIES construction (wrapping `file_share` for the delegate):**

```
(e_priv, e_pub) = fresh ephemeral P-256 keypair
Z               = ECDH(e_priv, delegate_pub)
wrap_key        = HKDF-SHA256(salt = file_id, ikm = Z,
                              info = "keystone/v1/wrap" ‖ e_pub ‖ delegate_pub, L = 32)
wrapped         = e_pub ‖ nonce ‖ AES-256-GCM(wrap_key, nonce, file_share, AAD = "KSW1" ‖ file_id ‖ delegate_id)
```

The ephemeral private key is discarded. Anyone other than the holder of `delegate_priv` (which cannot leave the Keystone) cannot compute Z.

**The Authority never sees:** `file_share`, FK, VK, or any credential.
**The owner never sends the file's content to the Authority.**

### 5.2 Redeem: delegate imports the file (UC-09)

1. Delegate app parses the header. Rejects unknown magic, unsupported version, or oversized fields.
2. Fetches the owner's signing public key from the Authority (or from the cached account record) and **verifies the file signature** (SEC-019). Failure rejects the file.
3. Delegate enters the pairing code. The app sends `redeem(delegation_id, code)` over TLS.
4. The Authority compares `HMAC(server_pepper, code)` in constant time, enforces the 15-minute expiry and the 5-attempt limit (FR-072), and moves the delegation to `active`.
5. The file is stored in app-private storage.

### 5.3 Unlock: delegate uses the file (UC-10)

```mermaid
sequenceDiagram
    autonumber
    participant D as Delegate app
    participant K as Android Keystore
    participant A as Authority

    D->>D: Local biometric / device credential
    D->>A: POST /unlock/challenge {delegation_id}
    A-->>D: challenge (32 random bytes, 60 s, single use)
    D->>K: sign("keystone/v1/unlock" ‖ challenge ‖ delegation_id ‖ device_id)
    K-->>D: signature
    D->>A: POST /unlock {delegation_id, challenge, signature}
    Note over A: Verify signature, challenge unused and fresh,<br/>delegation active and within policy,<br/>use limit not reached, rate limits
    A-->>D: released_share = ECIES(delegate_pub, authority_share), ttl
    D->>K: ECDH(ephemeral_pub from wrapped file_share)
    K-->>D: Z
    D->>D: file_share = unwrap; authority_share = ECIES-open
    D->>D: FK = HKDF(file_share ‖ authority_share); decrypt records in RAM
    Note over D: After ttl: zero FK, record keys, and plaintext
```

**Notes**

- **Double protection of the share in transit (SEC-018):** TLS protects the channel, and the share is additionally ECIES-encrypted to the delegate's device key, so a TLS-terminating proxy or log cannot read it.
- **Single-use challenges (SEC-009):** the Authority marks a challenge consumed on first use, even if verification fails.
- **Failures never leak detail:** a revoked, expired, unknown, or malformed request returns the same generic denial to the client. The distinction is stored in the audit log.
- **The delegate's Keystone keys** have `setUserAuthenticationRequired(true)` with a **10-second validity window**. The app prompts for biometric or device credential immediately before each unlock, and the signing and key-agreement operations then succeed for 10 seconds. A per-operation biometric `CryptoObject` is not available for `KeyAgreement` on Android 12 to 14, so the time-bound mode is used. It enforces the same rule, a fresh local authentication for each unlock, with a slightly longer window (FR-041, ADR-012).

### 5.4 Share lifetime and re-fetch (resolves TM-3)

| Parameter | Value |
|---|---|
| Challenge lifetime | 60 seconds |
| Released-share TTL (SEC-011) | 5 minutes |
| In-RAM key lifetime | Same as TTL. The client zeroes FK at expiry |
| Extension | The client re-requests a share before TTL ends while the delegate keeps using the app. Each re-request is a fresh revocation check |

**Revocation exposure window = TTL.** After the owner activates the kill switch, a delegate who unlocked 4 minutes earlier can still use the key for at most 1 minute more. The window is configurable down to 60 seconds for high-risk files, with the cost of more frequent server round-trips.

### 5.5 Revocation (UC-07)

1. Owner authenticates with biometric. The Keystone owner key signs the revoke request.
2. Authority verifies the signature and ownership, then **in one transaction**: sets state to `revoked`, **deletes the stored `authority_share`**, writes an audit event.
3. All further unlock requests fail.

Deleting the share (rather than just flagging it) means even a later database breach or a server-side bug cannot resurrect access. The file becomes permanently undecryptable.

### 5.6 Re-binding after delegate device change (FR-073)

1. The delegate registers a **replacement** device and the old device is revoked. Delegations bound to the old key become `suspended`.
2. The owner's app is notified, and the owner confirms the new device fingerprint.
3. The owner's app does not retain old shares, so it cannot re-wrap the existing file. Instead the owner **re-exports from the vault**, producing a new file with a fresh `file_share`, `authority_share`, and `file_id`. The old delegation is revoked and its share deleted.
4. A new pairing code is issued (section 5.1).

Re-export instead of re-wrapping is deliberate: the owner never has to store per-file shares, and every re-bind rotates all key material. See open issue CD-2.

## 6. Pairing Code (resolves TM-4 in part)

| Property | Value |
|---|---|
| Alphabet | Crockford Base32 (no I, L, O, U) |
| Length | 8 characters (40 bits) |
| Validity | 15 minutes, single use |
| Stored at Authority | `HMAC-SHA-256(server_pepper, delegation_id ‖ code)` |
| Attempt limit | 5, then the delegation is revoked and the owner must issue a new file |

A 40-bit code with a 5-attempt cap and 15-minute life gives an attacker under 2^-37 chance of guessing. The pairing code is **not** a cryptographic key. It only gates the `pending` to `active` transition server-side.

**TM-4 decision:** the delegate's device fingerprint is displayed to the owner at grant time (step 1 of UC-06) as an optional visual check. Binding the code into the key derivation is deferred.

## 7. Authority Server Cryptography

| Item | Treatment |
|---|---|
| `authority_share` at rest | AES-256-GCM under a server data key, `AAD = delegation_id`. The data key is held in an environment secret or key-management service, **never in the database** |
| Pairing code | HMAC-SHA-256 with a server pepper |
| Session tokens | 256-bit random, stored as SHA-256 hashes, short-lived |
| Account passwords | Argon2id (server-side parameters) |
| TLS | 1.2 minimum, 1.3 preferred; certificate validation always enabled |
| Logging | Never logs shares, tokens, challenges, or signatures |

**Combined-compromise scenario (AT-03):** if an attacker obtains the database **and** the server data key **and** a `.identity` file, they hold both shares but still lack the delegate's private key, so cannot unwrap `file_share`. A fourth element (the delegate's phone) is required.

## 8. File Integrity and Authenticity

- Each record is protected by AES-GCM with `file_id` and `record_id` in the AAD.
- The **entire preceding byte stream** of the file (preamble, `FILE_INFO`, `OWNER_KEY`, `WRAPPED_SHARE`, and every record) is signed by the owner's Keystone signing key (SEC-019). This replaces an earlier plan to sign a separate manifest of record hashes. Signing the whole stream is simpler and stronger.
- The delegate verifies the signature at import, **before any decryption**. This provides tamper detection without needing FK.
- The signed manifest also prevents record removal or reordering, and prevents a downgrade to an older, weaker format version (FR-026).

The byte layout is in `04-identity-format.md`.

## 9. Memory Hygiene and Platform Hardening

| Measure | Requirement |
|---|---|
| Keys held in `ByteArray`, not `String`, and zeroed after use | SEC-013 |
| `FLAG_SECURE` on vault, credential, and unlock screens | SEC-012 |
| `android:allowBackup="false"` and data-extraction rules excluding vault and file stores | SEC-012 |
| No key or plaintext in logs, crash reports, notifications, or clipboard | SEC-014, FR-046 |
| Plaintext password never rendered in delegate mode | FR-046 |
| Auto-lock after inactivity | FR-016 |
| Cryptographic code isolated in a module with a minimal public API | NFR-030 |

**Caveat:** the JVM can copy or retain objects, so zeroing is best-effort. This is a stated limitation under SEC-017.

## 10. Failure and Edge Cases

| Situation | Behaviour |
|---|---|
| GCM tag fails on a record | Reject that record, log a security-event type with no content, show a generic error |
| Header says unsupported version | Reject before any parsing of the body |
| Argon2id parameters in header below floor | Reject the vault header |
| Authority unreachable during unlock | Fail closed (NFR-010). No cached share is used after TTL |
| Device clock skewed | Expiry is enforced by the Authority's clock only (AT-14) |
| Challenge reused | Denied, event logged |
| Nonce generation failure | Abort the operation. Never fall back to a counter or constant |
| Owner re-exports the same credentials | New `file_id`, new shares, new keys. Nothing reused |

## 11. Test Strategy for Cryptography

Details go in `05-test-plan.md`. Required categories:

| Category | Examples |
|---|---|
| Known-answer tests | RFC 5869 HKDF vectors; RFC 9106 Argon2id vectors; NIST AES-GCM vectors |
| Round-trip | Encrypt then decrypt for all record sizes, including empty and maximum fields |
| Tamper tests | Flip one bit in each field: header, nonce, ciphertext, tag, AAD fields, signature. Every case must fail |
| Share independence | Decryption fails with only `file_share`, only `authority_share`, or a wrong pairing |
| Key separation | Different `info` strings yield different keys |
| Uniqueness | Nonces unique over 100,000 generated records; `file_id` unique |
| Protocol | Replayed challenge denied; expired challenge denied; revoked delegation denied; share deleted after revoke |
| Negative | Wrong device key cannot unwrap `file_share`; a copied file on a second device is useless |

Target: at least 90% line coverage for the crypto module (NFR-031).

## 12. Requirements Traceability

| Design element | Requirements |
|---|---|
| Argon2id, KEK, VK wrapping | FR-010, FR-011, SEC-001, SEC-002 |
| Biometric wrap key | FR-015, SEC-008 |
| Per-file keys, share split | FR-023, SEC-006, SEC-007 |
| Record encryption, AAD | FR-011, FR-025, SEC-001, SEC-003, SEC-004 |
| ECIES wrapping | FR-030, SEC-008, SEC-018 |
| Challenge protocol | FR-042, SEC-009 |
| TTL and re-fetch | FR-044, SEC-011 |
| Revocation, share deletion | FR-034, FR-037, FR-033 |
| Pairing code | FR-070 to FR-072 |
| File signature | FR-025, FR-026, SEC-019 |
| Memory hygiene | FR-043, FR-046, SEC-012 to SEC-014 |

## 13. Open Issues

| # | Issue | Resolve by |
|---|---|---|
| CD-1 | Library choice: Tink only, or libsodium plus Tink. Libsodium is needed for Argon2id on-device. Confirm the binding is maintained. | Week 2 spike |
| CD-2 | Re-binding by re-export rotates all keys, which is clean but means the delegate needs a new file. Is that acceptable for the MVP? | HLD review |
| CD-3 | Should the owner be able to keep per-file `authority_share` copies for backup? Currently no. | HLD review |
| CD-4 | ~~Embed the owner's signing key in the file?~~ **Resolved:** embedded for display only; trust anchor is the Authority's registered key (`04-identity-format.md`, section 4.2). | Closed |
| CD-5 | Argon2id benchmark target (500 ms) to be verified on a real mid-range device. | Prototype |
