# Keystone: `.identity` File Format Specification

| Field | Value |
|---|---|
| Document ID | KS-DOC-04 |
| Format version | 1.0 |
| Document version | 0.1 (draft) |
| Status | Draft for review |
| Depends on | `03-crypto-design.md`, `01-SRS.md` (v0.2) |
| Resolves | CD-4 |
| Satisfies | FR-020 to FR-027, SEC-004, SEC-019 |

The key words "MUST", "MUST NOT", "SHOULD" and "MAY" are used as in RFC 2119.

---

## 1. Overview

An `.identity` file is a self-contained, signed, encrypted container holding a set of credentials for **one delegate** under **one delegation**. It is independent of Android: any client that implements this document and `03-crypto-design.md` can read it.

A file does **not** contain: the vault key, the master password, the Authority's key share, the vault ID, or any plaintext credential data. A subset file is structurally identical to a full-export file and carries no trace of the credentials it omits (FR-022).

### 1.1 Identification

| Property | Value |
|---|---|
| File extension | `.identity` |
| MIME type | `application/x-keystone-identity` |
| Magic number | `89 4B 53 49 44 0D 0A 1A` (`\x89KSID\r\n\x1A`) |
| Byte order | Big-endian for all integers |
| Text encoding | UTF-8 (inside encrypted payloads only) |
| Identifiers | 16 raw bytes (UUID/random), not text |

The magic number follows the PNG convention: a high-bit byte (detects 7-bit stripping), the ASCII tag, and a CR-LF-SUB sequence (detects newline translation and early end-of-file in text-mode transfers).

## 2. Cryptographic Suite

Version 1.0 defines one suite. The file carries a suite ID rather than separate algorithm fields, so an attacker cannot mix and match weak components.

| Suite ID | Name | Components |
|---|---|---|
| `0x01` | `KS-SUITE-1` | AES-256-GCM (records, wrap), HKDF-SHA-256, ECDH P-256, ECDSA P-256 with SHA-256, SHA-256 |

Readers MUST reject any suite ID they do not implement. There is no negotiation.

## 3. Container Layout

```
+---------------------------+
| Preamble          (12 B)  |
+---------------------------+
| Section FILE_INFO         |   exactly once, first
+---------------------------+
| Section OWNER_KEY         |   exactly once, second
+---------------------------+
| Section WRAPPED_SHARE     |   exactly once, third
+---------------------------+
| Section RECORD   x N      |   zero or more, then
+---------------------------+
| Section SIGNATURE         |   exactly once, last
+---------------------------+
```

Sections MUST appear in this order. Any file with extra bytes after the SIGNATURE section MUST be rejected.

### 3.1 Preamble (12 bytes, offset 0)

| Offset | Size | Field | Value / rule |
|---|---|---|---|
| 0 | 8 | `magic` | `89 4B 53 49 44 0D 0A 1A` |
| 8 | 1 | `version_major` | `0x01` |
| 9 | 1 | `version_minor` | `0x00` |
| 10 | 2 | `flags` | MUST be `0x0000` in version 1.0. Non-zero MUST be rejected |

### 3.2 Section framing

Every section starts with a 6-byte header followed by its payload:

| Offset | Size | Field |
|---|---|---|
| 0 | 2 | `type` (u16) |
| 2 | 4 | `length` (u32): payload length in bytes, excluding this 6-byte header |
| 6 | `length` | payload |

| Type | Name | Criticality |
|---|---|---|
| `0x0001` | `FILE_INFO` | Critical |
| `0x0002` | `OWNER_KEY` | Critical |
| `0x0003` | `WRAPPED_SHARE` | Critical |
| `0x0004` | `RECORD` | Critical, repeatable |
| `0x00FF` | `SIGNATURE` | Critical, last |
| `0x8000` to `0xFFFE` | Reserved for future minor versions | **Non-critical** (readers skip, but they are still covered by the signature) |

All other values (including `0x0000` and `0x0005` to `0x7FFF`) are critical and unknown: readers MUST reject the file.

## 4. Section Definitions

### 4.1 `FILE_INFO` (type `0x0001`, length 80)

| Offset | Size | Field | Notes |
|---|---|---|---|
| 0 | 16 | `file_id` | Random per export. Used as HKDF salt and in AAD |
| 16 | 8 | `created_at` | Unix seconds, u64. Informational only. Never used for expiry |
| 24 | 16 | `owner_id` | Account ID of the owner at the Authority |
| 40 | 16 | `delegate_id` | Account ID of the intended delegate |
| 56 | 16 | `delegation_id` | Delegation ID at the Authority |
| 72 | 4 | `record_count` | u32. Number of `RECORD` sections |
| 76 | 1 | `suite_id` | `0x01` |
| 77 | 3 | `reserved` | MUST be zero |

No label, vault name, or vault ID appears here. A display name for the file, if any, is stored inside the encrypted meta record (section 4.4).

### 4.2 `OWNER_KEY` (type `0x0002`, length 65)

| Offset | Size | Field |
|---|---|---|
| 0 | 65 | Owner signing public key, uncompressed SEC1 point: `0x04 ‖ X(32) ‖ Y(32)` |

**Trust rule (resolves CD-4):** The embedded key is a **convenience for display and offline sanity checks only**. It is **not** the trust anchor. A reader MUST obtain the owner's registered signing key from the Authority and MUST reject the file if the embedded key differs. Otherwise anyone could forge a file with their own key.

### 4.3 `WRAPPED_SHARE` (type `0x0003`, length 125)

The file share, encrypted to the delegate's device public key (`03-crypto-design.md`, section 5.1).

| Offset | Size | Field |
|---|---|---|
| 0 | 65 | `ephemeral_pub`: uncompressed P-256 point |
| 65 | 12 | `nonce` |
| 77 | 48 | `ciphertext ‖ tag`: 32-byte share plus 16-byte GCM tag |

AAD for this encryption: `"KSW1" ‖ file_id ‖ delegate_id`.

### 4.4 `RECORD` (type `0x0004`)

| Offset | Size | Field | Notes |
|---|---|---|---|
| 0 | 16 | `record_id` | Unique within the file. Random, except the meta record (below) |
| 16 | 12 | `nonce` | Random per record |
| 28 | 4 | `ct_len` | u32. MUST equal `length - 32` |
| 32 | `ct_len` | `ciphertext ‖ tag` | AES-256-GCM, 16-byte tag at the end |

**Encryption:**

```
record_key = HKDF-SHA256(salt = "", ikm = FK,
                         info = "keystone/v1/record" ‖ record_id, L = 32)
AAD        = "KSF1" ‖ file_id ‖ record_id ‖ version_major ‖ version_minor
ciphertext ‖ tag = AES-256-GCM(record_key, nonce, padded_plaintext, AAD)
```

**Plaintext padding (length hiding):**

```
padded_plaintext = u32(len(data)) ‖ data ‖ 0x00 x pad
total length rounded up to a multiple of 256 bytes
```

On decryption the reader MUST check that the declared `len(data)` fits and that all pad bytes are zero.

**Plaintext payload** (`data`), see ADR-015:

```
u16(secret_len) ‖ secret ‖ UTF-8 JSON object
```

For a credential record, `secret` is the password: 0 to 1024 bytes, copied as is. It is never part of the JSON, so
a reader can move it straight into a wipeable buffer. For the meta record `secret_len` MUST be 0.

Credential JSON:

```json
{
  "v": 1,
  "type": "credential",
  "label": "Dad's bank",
  "username": "magic.dad",
  "target": {
    "kind": "android_package",
    "value": "com.example.bank",
    "cert_sha256": ["AB:CD:..."]
  },
  "notes": ""
}
```

| JSON field | Rule |
|---|---|
| `v` | Payload schema version, `1` |
| `type` | `"credential"` or `"meta"` |
| `label` | Display name shown to the delegate. Max 128 UTF-8 bytes |
| `username` | Max 256 bytes |
| `target.kind` | `"android_package"` or `"web_domain"` |
| `target.value` | Package name, or registrable domain (no scheme or path) |
| `target.cert_sha256` | For `android_package`: allowed signing-certificate hashes. Used by the matcher (threat model TM-1, AT-08) |
| `notes` | Max 1024 bytes. Omitted in delegate mode unless the owner marks it shareable |

**Meta record:** exactly **one** record with `record_id` = 16 zero bytes, `type: "meta"`, carrying `{ "v":1, "type":"meta", "display_name":"...", "created_by":"..." }`. Readers MUST NOT treat it as a credential. It keeps the display name out of the plaintext header.

Unknown JSON fields MUST be ignored, which permits minor-version additions to the payload schema.

### 4.5 `SIGNATURE` (type `0x00FF`, length 64)

| Offset | Size | Field |
|---|---|---|
| 0 | 64 | ECDSA P-256 signature in IEEE P1363 form: `r(32) ‖ s(32)` |

**Signed message:**

```
M   = "keystone/v1/file" ‖ (all file bytes from offset 0 up to, but excluding, the SIGNATURE section header)
sig = ECDSA-P256-SHA256(owner_signing_key, M)
```

The signature therefore covers the preamble, every section header and payload, including all ciphertext and any non-critical sections. This **supersedes the "manifest with record hashes" wording in `03-crypto-design.md` section 8**: signing the complete preceding byte stream gives the same guarantees more simply.

Android's Keystore returns DER-encoded signatures. Implementations MUST convert to and from P1363 at the boundary and reject non-canonical encodings.

## 5. Worked Size Example

A file with 10 credentials plus the meta record (11 records), each padded plaintext 256 bytes:

| Part | Bytes |
|---|---|
| Preamble | 12 |
| `FILE_INFO` (6 + 80) | 86 |
| `OWNER_KEY` (6 + 65) | 71 |
| `WRAPPED_SHARE` (6 + 125) | 131 |
| 11 x `RECORD` (6 + 32 + 256 + 16 = 310) | 3,410 |
| `SIGNATURE` (6 + 64) | 70 |
| **Total** | **3,780** |

A typical credential (under 256 bytes of JSON) fits in a single 256-byte padded block. A 500-credential file is about 155 KB, well within NFR-004.

## 6. Parsing and Validation Algorithm

The file is **untrusted input**. Parsing happens before any signature is verified, so the parser MUST be defensive: bounds-check every length before allocating or reading, never recurse, and never allocate based on an unvalidated length.

### 6.1 Limits

| Limit | Value |
|---|---|
| Maximum file size | 8 MiB |
| Maximum `RECORD` sections | 1,000, including the meta record |
| Maximum single record `length` | 17,000 bytes (16 KiB plaintext, padding, tag, and framing) |
| Maximum non-critical sections | 16 |

### 6.2 Procedure (mandatory order)

1. **Size check.** Reject if the file exceeds 8 MiB or is shorter than the minimum possible size (12 + 86 + 71 + 131 + 70 = 370 bytes).
2. **Magic.** Compare the first 8 bytes. Reject on mismatch.
3. **Version.** `version_major` MUST equal `1`. A higher major is rejected with an "unsupported version" error (FR-026). A higher minor with only non-critical additions is accepted.
4. **Flags.** MUST be zero.
5. **Section walk.** Starting at offset 12, read section headers. For each: check that the 6-byte header and `length` bytes fit within the file (using overflow-safe arithmetic). Enforce the section order and per-type exact lengths. Reject unknown critical types. Count records.
6. **End check.** The `SIGNATURE` section MUST end exactly at the end of the file.
7. **Structural checks.** `record_count` equals the number of `RECORD` sections. Each `record_id` is unique. Exactly one meta record ID (all zeros) exists. `FILE_INFO` reserved bytes are zero. `ct_len = length - 32` for each record.
8. **Authority cross-checks (online).** Fetch the delegation by `delegation_id`. `file_id`, `owner_id` and `delegate_id` MUST match the Authority record and the signed-in account. The embedded `OWNER_KEY` MUST equal the owner's registered signing key.
9. **Signature.** Verify with the owner's registered key. **Reject on failure** (SEC-019, FR-025).
10. **Only now** may the client proceed to pairing, unwrapping, or decrypting.

Errors in steps 1 to 7 are "malformed file". Step 8 failures are "file does not match your account or delegation". Step 9 is "file has been altered". None of these messages exposes cryptographic detail (NFR-022).

## 7. Versioning and Compatibility

| Change | Version effect |
|---|---|
| New non-critical section types (`0x8000+`) | Minor bump. Old readers skip them. Signature still covers them |
| New JSON fields in record payloads | No container bump. Readers ignore unknown fields |
| New suite, new critical section, changed layout | Major bump. Old readers reject cleanly |
| Changing AAD or KDF contexts | Major bump |

Writers MUST emit the lowest version that can express the file. Readers MUST NOT silently "upgrade" a file. Re-export produces a new file.

## 8. Android Integration

| Aspect | Rule |
|---|---|
| Intent filter | `ACTION_VIEW` and `ACTION_SEND` for MIME `application/x-keystone-identity` **and** a path-pattern fallback for `*.identity`, since many apps deliver unknown extensions as `application/octet-stream` |
| Content detection | Sniff the magic number; never trust the extension or MIME type |
| Import location | Copy into app-private storage (`filesDir`), excluded from backups (SEC-012) |
| Export | Storage Access Framework `ACTION_CREATE_DOCUMENT` |
| Sharing | `ACTION_SEND` through the system share sheet with a read grant. The pairing code is **not** attached. It is shown on screen separately |
| Temp files | Written to app-private cache and deleted after export |

## 9. Kotlin Interface Sketch (LLD preview)

```kotlin
data class IdentityFile(
    val fileId: ByteArray,          // 16
    val createdAt: Long,
    val ownerId: ByteArray,         // 16
    val delegateId: ByteArray,      // 16
    val delegationId: ByteArray,    // 16
    val ownerKey: ByteArray,        // 65
    val wrappedShare: WrappedShare, // 125
    val records: List<EncryptedRecord>,
    val signature: ByteArray,       // 64
    val signedBytes: ByteArray      // exact bytes covered by the signature
)

interface IdentityFileCodec {
    fun parse(bytes: ByteArray): ParseResult      // steps 1-7, no crypto
    fun serialize(file: UnsignedIdentityFile, signer: Signer): ByteArray
}

sealed interface ParseResult {
    data class Ok(val file: IdentityFile) : ParseResult
    data class Malformed(val reason: MalformedReason) : ParseResult
    data class UnsupportedVersion(val major: Int, val minor: Int) : ParseResult
}
```

The codec performs **only** structural parsing. Signature verification, unwrapping and decryption live in the crypto module, keeping the parser free of key material and easy to fuzz.

## 10. Test Requirements

| Test class | Cases |
|---|---|
| Round trip | Serialize then parse for 0, 1, 10, 999 credentials plus the meta record; maximum-size fields |
| Golden vectors | A fixed-key reference file checked into `docs/test-vectors/` with expected hash and decrypted content |
| Truncation | Truncate at every byte offset of a valid file. Every case MUST fail cleanly |
| Bit flips | Flip each byte of a valid file in turn (preamble, headers, nonce, ciphertext, tag, signature). Every case MUST be rejected |
| Length attacks | Section `length` of `0`, `0xFFFFFFFF`, and overflow values near `2^32`. No crash, no large allocation |
| Structure | Duplicate record IDs, missing meta record, wrong section order, extra trailing bytes, unknown critical type, non-zero flags or reserved bytes |
| Version | Major 2 rejected; minor 1 with a non-critical section accepted and skipped |
| Authority mismatch | Wrong `delegate_id`, wrong `delegation_id`, foreign `OWNER_KEY`: all rejected |
| Subset | Subset file contains no ID, label, size hint or ciphertext of excluded credentials |
| Fuzzing | Run the parser under a coverage-guided fuzzer (for example Jazzer) for at least 1 hour with no crash |

## 11. Requirements Traceability

| Element | Requirements |
|---|---|
| Whole container | FR-020, FR-021, FR-027 |
| Subset structure | FR-022 |
| Fresh `file_id` and nonces | FR-023, SEC-003 |
| Magic and version fields | FR-024, FR-026 |
| Signature and parse order | FR-025, SEC-019 |
| AAD binding | SEC-004 |
| Padding | Defence in depth (no direct requirement) |
| Size limits and strict parsing | NFR-004, NFR-022 |

## 12. Open Issues

| # | Issue | Resolve by |
|---|---|---|
| FF-1 | Whether to compress records. Currently no, because compression before encryption can leak information about content and the data is tiny. | Closed unless sizes become a problem |
| FF-2 | Whether `created_at` should be removed to minimise metadata. It is useful to display, but is only informational. | HLD review |
| FF-3 | JSON versus CBOR for record payloads. JSON is chosen for debuggability; CBOR would be more compact and deterministic. | LLD |
| FF-4 | Whether very large `notes` fields should be split to a separate record type. | Not needed for MVP |
