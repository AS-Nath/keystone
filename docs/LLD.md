# Keystone: Low-Level Design (LLD)

| Field | Value |
|---|---|
| Document ID | KS-DOC-LLD |
| Version | 0.2 (draft) |
| Status | Draft for review |
| Depends on | `HLD.md`, `docs/01-SRS.md` (v0.3), `docs/03-crypto-design.md`, `docs/04-identity-format.md` |
| Feeds | Implementation, `docs/api/openapi.yaml`, `docs/05-test-plan.md` |

---

## 1. Purpose and Conventions

This document specifies modules, packages, types, algorithms, schemas, and error handling in enough detail to implement directly. The HLD says *what* the parts are; this says *how* each one works.

| Convention | Rule |
|---|---|
| Base package | `dev.keystone` |
| Language | Kotlin 2.x, JVM target 17 |
| Naming | `PascalCase` types, `camelCase` members, `UPPER_SNAKE` constants |
| Errors | Expected failures are returned as sealed `Result` types. Exceptions are for programmer errors and unrecoverable platform faults |
| Secrets | Held as `SecretBytes` (section 3.1). Never `String`. Never logged |
| Time | All time comes from an injected `Clock`. Server time is authoritative |
| Byte order | Big-endian in all binary formats |
| IDs | 16-byte values, `UUID` in code and API (lowercase hyphenated string in JSON, raw 16 bytes in files) |
| Binary in JSON | Base64url without padding |

## 2. Repository and Gradle Layout

```
keystone/
├── settings.gradle.kts
├── gradle/libs.versions.toml           # version catalog, all versions pinned here
├── core/
│   ├── crypto/                         # pure Kotlin/JVM library
│   ├── identity-format/                # pure Kotlin/JVM library
│   └── protocol/                       # shared DTOs and signing-string builders (pure JVM)
├── android/
│   ├── app/
│   ├── core-security/
│   ├── core-database/
│   ├── core-network/
│   ├── core-domain/
│   ├── feature-auth/
│   ├── feature-vault/
│   ├── feature-credentials/
│   ├── feature-delegation/
│   ├── feature-unlock/
│   ├── feature-autofill/
│   └── feature-audit/
├── backend/
│   └── authority/
├── demo-site/
└── docs/                               # includes HLD.md and LLD.md
```

`core/protocol` is an addition to the HLD. It holds the API DTOs and the canonical strings that are signed, so client and server cannot drift apart.

**Dependency rules (enforced in Gradle):**

| Module | May depend on |
|---|---|
| `core/crypto` | JDK, Bouncy Castle (`bcprov`) |
| `core/identity-format` | `core/crypto`, kotlinx.serialization (record payloads, ADR-015), JDK |
| `core/protocol` | `core/crypto`, kotlinx.serialization |
| `android/core-security` | `core/crypto`, AndroidX Biometric |
| `android/core-database` | Room, `core/crypto` (types only) |
| `android/core-network` | `core/protocol`, OkHttp, Retrofit |
| `android/core-domain` | all `core/*`, `core-security`, `core-database`, `core-network` |
| `android/feature-*` | `core-domain`, Compose |
| `android/app` | all features |
| `backend/authority` | `core/*`, Ktor, Exposed, PostgreSQL driver |

A CI check fails the build if `core/*` imports `android.*` or any Android module.

## 3. `core/crypto`

### 3.1 Secret handling

```kotlin
package dev.keystone.crypto

/** Owns a byte array that is zeroed on close. toString() never reveals content. */
class SecretBytes private constructor(private val bytes: ByteArray) : AutoCloseable {
    val size: Int get() = bytes.size
    fun <R> withBytes(block: (ByteArray) -> R): R   // gives access for the duration of block only
    fun copy(): SecretBytes                    // independent copy, caller must close
    override fun close()                       // fills with zeros, marks closed
    override fun toString() = "SecretBytes(***)"
    companion object {
        fun of(bytes: ByteArray): SecretBytes  // takes ownership
        fun random(size: Int, rng: SecureRandom): SecretBytes
    }
}
```

`use { }` is left to Kotlin's `AutoCloseable` extension, so it closes the instance as expected. A member named `use` would shadow it and leave secrets open.

Rules: accessing a closed instance throws `IllegalStateException`. `equals` is not overridden (compare with `constantTimeEquals`).

### 3.2 Primitives

```kotlin
data class Argon2idParams(val memoryKiB: Int, val iterations: Int, val parallelism: Int) {
    // floor (03 s4.2) and ceiling (stops an edited header exhausting the device)
    init { require(memoryKiB in 32 * 1024..512 * 1024 && iterations in 2..64 && parallelism in 1..4) }
    companion object { val DEFAULT = Argon2idParams(64 * 1024, 3, 1) }
}

interface PasswordKdf {
    fun derive(password: CharArray, salt: ByteArray, params: Argon2idParams, outLen: Int = 32): SecretBytes
    fun calibrate(targetMillis: Long = 500, start: Argon2idParams = Argon2idParams.DEFAULT): Argon2idParams
}

class SealedBox(val nonce: ByteArray /*12*/, val ciphertextAndTag: ByteArray)

interface Aead {
    fun seal(key: SecretBytes, plaintext: ByteArray, aad: ByteArray): SealedBox   // random nonce inside
    fun open(key: SecretBytes, box: SealedBox, aad: ByteArray): ByteArray?        // null on tag failure
}

interface Hkdf {
    fun derive(ikm: SecretBytes, salt: ByteArray, info: ByteArray, length: Int = 32): SecretBytes
}
```

Implementation notes:

- `Aead.seal` generates the nonce with `SecureRandom`. If the RNG throws, the exception propagates; there is no fallback (`03` section 10).
- `Aead.open` returns `null` on authentication failure, never partial plaintext.
- `PasswordKdf.derive` zeroes the `CharArray` copy it makes internally. The caller zeroes its own.
- `calibrate` measures one derivation with `start`, scales `iterations` up in steps until it takes at least `targetMillis`, and caps total time at the NFR-001 limit of 1,500 ms. It never goes below the floor.

### 3.3 Domain separation constants

```kotlin
object Ctx {
    val FILE_KEY   = "keystone/v1/file-key".toByteArray()
    val RECORD     = "keystone/v1/record".toByteArray()    // ‖ record_id
    val WRAP       = "keystone/v1/wrap".toByteArray()      // ‖ e_pub ‖ delegate_pub
    val UNLOCK     = "keystone/v1/unlock".toByteArray()
    val OP         = "keystone/v1/op".toByteArray()
    val AUTH       = "keystone/v1/auth".toByteArray()
    val FILE_SIG   = "keystone/v1/file".toByteArray()
    const val AAD_FILE   = "KSF1"
    const val AAD_VAULT  = "KSV1"
    const val AAD_WRAP   = "KSW1"
    const val AAD_SHARE  = "KSS1"   // authority share at rest
    const val AAD_VKWRAP = "KSK1"   // vault key wrapping
    const val AAD_RELEASE = "KSR1"  // authority share released to a device (ECIES envelope)
}
```

Every `info` and AAD string in the codebase is one of these constants. A unit test asserts that all constants are pairwise distinct.

### 3.4 Key splitting and record cipher

```kotlin
class FileKeyMaterial(val fileShare: SecretBytes, val authorityShare: SecretBytes, val fileId: ByteArray)

object KeySplitter {
    fun newShares(rng: SecureRandom): Pair<SecretBytes, SecretBytes>      // 32 B each
    fun deriveFileKey(fileId: ByteArray, fileShare: SecretBytes,
                      authorityShare: SecretBytes, hkdf: Hkdf): SecretBytes
    // ikm = fileShare ‖ authorityShare, salt = fileId, info = Ctx.FILE_KEY
}

class RecordCipher(private val aead: Aead, private val hkdf: Hkdf) {
    fun seal(rootKey: SecretBytes, scope: RecordScope, recordId: ByteArray,
             payload: ByteArray): SealedBox          // pads, derives record key, encrypts
    fun open(rootKey: SecretBytes, scope: RecordScope, recordId: ByteArray,
             box: SealedBox): RecordOpenResult
}

enum class RecordScope(val aadTag: String) { LOCAL(Ctx.AAD_VAULT), FILE(Ctx.AAD_FILE) }
// For FILE scope the AAD owner id is file_id; for LOCAL it is vault_id.
// AAD = tag ‖ ownerId ‖ recordId ‖ version_major ‖ version_minor

sealed interface RecordOpenResult {
    class Ok(val payload: SecretBytes) : RecordOpenResult
    object AuthFailed : RecordOpenResult
    object BadPadding : RecordOpenResult
}
```

`seal` and `open` take the owner id (file or vault id) as part of a `RecordScope` instance; the sketch above omits it for brevity: the real type is `class RecordScope(val kind: Kind, val ownerId: ByteArray, val versionMajor: Byte = 1, val versionMinor: Byte = 0)`.

**Padding** (`Padding.pad(data): ByteArray`, `Padding.unpad(padded): ByteArray?`): `u32(len) ‖ data ‖ zeros` to a multiple of 256. `unpad` returns `null` if the declared length exceeds the buffer or any pad byte is non-zero.

### 3.5 ECIES, signatures, key agreement

```kotlin
/** Abstracts ECDH so the private key can live in Android Keystore. */
interface KeyAgreementProvider {
    fun agree(peerPublicUncompressed: ByteArray): SecretBytes   // raw shared secret Z
}

interface Signer { fun sign(message: ByteArray): ByteArray /* P1363, 64 B */ }
interface SignatureVerifier { fun verify(publicUncompressed: ByteArray, message: ByteArray, sigP1363: ByteArray): Boolean }

class Ecies(private val aead: Aead, private val hkdf: Hkdf, private val rng: SecureRandom) {
    class Envelope(val ephemeralPub: ByteArray /*65*/, val box: SealedBox)

    fun seal(recipientPub: ByteArray, plaintext: SecretBytes,
             saltFileOrCtx: ByteArray, aad: ByteArray): Envelope
    fun open(envelope: Envelope, recipientPub: ByteArray, agreement: KeyAgreementProvider,
             salt: ByteArray, aad: ByteArray): SecretBytes?
}
```

`seal` and `open` derive `wrap_key = HKDF(salt, Z, Ctx.WRAP ‖ e_pub ‖ recipientPub)`. `seal` validates that `recipientPub` is a point on the curve (reject infinity and invalid points) before use. The ephemeral private key is a local variable and is dropped after use (JCA gives no reliable way to zero it). `open` also validates `ephemeralPub`.

`SignatureVerifier` rejects signatures that are not exactly 64 bytes, and rejects `r = 0` or `s = 0` and values `>= n`.

### 3.6 Vault key management

```kotlin
class VaultHeader(
    val vaultId: ByteArray, val kdfSalt: ByteArray, val kdfParams: Argon2idParams,
    val vkWrappedByPassword: SealedBox, val vkWrappedByBiometric: SealedBox? )

class VaultCrypto(kdf: PasswordKdf, aead: Aead, rng: SecureRandom) {
    fun createVault(password: CharArray, params: Argon2idParams = Argon2idParams.DEFAULT):
        Pair<VaultHeader, SecretBytes /*VK, caller closes*/>
    fun unlockWithPassword(header: VaultHeader, password: CharArray): SecretBytes?     // null = wrong password
    fun changePassword(header: VaultHeader, old: CharArray, new: CharArray): VaultHeader?
    fun rewrapParams(header: VaultHeader, password: CharArray, newParams: Argon2idParams): VaultHeader?
}
```

- VK wrapping AAD: `Ctx.AAD_VKWRAP ‖ vaultId ‖ kdfParams (12 bytes) ‖ kdfSalt`. Binding the parameters into the AAD makes downgrading them in the header detectable.
- A wrong password and a tampered header both yield `null`. The UI says "incorrect password or damaged vault".
- Biometric wrapping uses the Keystore AES key (section 4), not this class. `VaultCrypto` only handles the password path; `core-security` handles the Keystore path and both produce the same VK.

### 3.7 Errors

```kotlin
sealed class CryptoError : Exception() {   // classes, so each throw has its own stack trace
    class AuthenticationFailed : CryptoError()
    class InvalidKeyMaterial : CryptoError()
    class InvalidParameters : CryptoError()
    class RngFailure(cause: Throwable) : CryptoError()
}
```

## 4. `android/core-security`

### 4.1 `DeviceKeyStore`

```kotlin
interface DeviceKeyStore {
    fun ensureDeviceKeys(accountId: UUID): DevicePublicKeys   // generates if absent
    fun signer(accountId: UUID): Signer                       // ECDSA P-256 / SHA-256
    fun agreement(accountId: UUID): KeyAgreementProvider      // ECDH P-256
    fun biometricVaultWrapper(vaultId: UUID): VaultKeyWrapper // AES-256-GCM, auth-gated
    fun deleteAll(accountId: UUID)
}
class DevicePublicKeys(val signPub: ByteArray /*65*/, val agreePub: ByteArray /*65*/)
```

**`KeystoreDeviceKeyStore` key specifications**

| Alias | Algorithm | Purposes | Flags |
|---|---|---|---|
| `ks_sign_<accountId>` | EC `secp256r1` | `PURPOSE_SIGN` | digest SHA-256; `setUserAuthenticationRequired(true)`, `setUserAuthenticationParameters(10, BIOMETRIC_STRONG or DEVICE_CREDENTIAL)`; `setIsStrongBoxBacked(true)` attempted, fallback to TEE |
| `ks_agree_<accountId>` | EC `secp256r1` | `PURPOSE_AGREE_KEY` | same authentication parameters; same StrongBox fallback |
| `ks_bio_<vaultId>` | AES-256 | `PURPOSE_ENCRYPT or PURPOSE_DECRYPT` | GCM, no padding; `setUserAuthenticationRequired(true)`, `setInvalidatedByBiometricEnrollment(true)`, biometric strong only |

Design notes:

- **Time-bound authentication (10 s) instead of per-operation `CryptoObject`.** `BiometricPrompt.CryptoObject` does not support `KeyAgreement` on API 31 to 34, so ECDH operations use the authentication-validity-window mode. The app triggers `BiometricGate.authenticate()` immediately before an unlock; the following Keystore operations succeed for 10 seconds. This is the same security boundary (a fresh authentication gates each unlock) with a slightly longer window, and is recorded in ADR-012.
- Keys are generated once per account per device. A reinstall loses the keys by design. The account then needs re-registration of the device (FR-073 for delegates).
- Key attestation (`setAttestationChallenge`) is **not** used in the MVP. Listed as future hardening.
- `signer()` and `agreement()` return thin wrappers that fail with `UserAuthRequired` if the validity window has expired. Callers catch this and re-prompt.

### 4.2 `BiometricGate`

```kotlin
interface BiometricGate {
    suspend fun authenticate(activity: FragmentActivity, title: String, subtitle: String): AuthResult
}
sealed interface AuthResult { object Success; object Cancelled; data class Failed(val code: Int); object NotAvailable }
```

Uses `BiometricPrompt` with `BIOMETRIC_STRONG or DEVICE_CREDENTIAL` (FR-015, IR-005). `NotAvailable` leads the UI to explain that a screen lock is required.

### 4.3 Platform hardening helpers

| Helper | Behaviour |
|---|---|
| `SecureWindow.apply(activity)` | Sets `FLAG_SECURE` (SEC-012). Applied in a base `SecureActivity` and a Compose `SecureScreen` wrapper |
| `ClipboardGuard` | There is no code path that writes secrets to the clipboard. A lint rule bans `ClipboardManager.setPrimaryClip` in feature modules |
| `LockOnBackground` | Observes `ProcessLifecycleOwner`. Locks the vault and closes sessions after the grace period (default 15 s) in the background (FR-016) |
| `Manifest` | `allowBackup=false`, `dataExtractionRules` excluding all, `usesCleartextTraffic=false`, `exported=false` on every component except the launcher activity, autofill service, and the file-view activity |

## 5. `core/identity-format`

### 5.1 Types

```kotlin
object IdentityFormat {
    val MAGIC = byteArrayOf(0x89.toByte(), 0x4B, 0x53, 0x49, 0x44, 0x0D, 0x0A, 0x1A)
    const val VERSION_MAJOR = 1; const val VERSION_MINOR = 0
    const val MAX_FILE_BYTES = 8 * 1024 * 1024
    const val MAX_RECORDS = 1000
    const val MAX_RECORD_SECTION = 17_000
    const val MAX_NONCRITICAL = 16
    const val SUITE_1: Byte = 0x01
}

enum class SectionType(val code: Int) { FILE_INFO(1), OWNER_KEY(2), WRAPPED_SHARE(3), RECORD(4), SIGNATURE(0xFF) }

class FileInfo(val fileId: ByteArray, val createdAt: Long, val ownerId: UUID,
               val delegateId: UUID, val delegationId: UUID, val recordCount: Int, val suiteId: Byte)
class WrappedShare(val ephemeralPub: ByteArray, val nonce: ByteArray, val ciphertextAndTag: ByteArray)
class EncryptedRecord(val recordId: ByteArray, val nonce: ByteArray, val ciphertextAndTag: ByteArray)

class ParsedIdentityFile(
    val versionMajor: Byte, val versionMinor: Byte,   // both are bound into each record's AAD
    val info: FileInfo, val ownerKey: ByteArray, val wrappedShare: WrappedShare,
    val records: List<EncryptedRecord>, val signature: ByteArray,
    val signedBytes: ByteArray        // exact slice covered by the signature, Ctx.FILE_SIG excluded
)
```

### 5.2 Codec

```kotlin
interface IdentityFileCodec {
    fun parse(bytes: ByteArray): ParseResult                       // HLD/format spec steps 1-7, no crypto
    fun build(unsigned: UnsignedIdentityFile, signer: Signer): ByteArray
}

sealed interface ParseResult {
    class Ok(val file: ParsedIdentityFile) : ParseResult
    class Malformed(val reason: MalformedReason) : ParseResult
    class UnsupportedVersion(val major: Int, val minor: Int) : ParseResult
}

enum class MalformedReason {
    TOO_SHORT, TOO_LARGE, BAD_MAGIC, BAD_FLAGS, TRUNCATED_SECTION, BAD_SECTION_ORDER,
    BAD_SECTION_LENGTH, UNKNOWN_CRITICAL_SECTION, TRAILING_BYTES, RECORD_COUNT_MISMATCH,
    DUPLICATE_RECORD_ID, MISSING_META_RECORD, BAD_RESERVED_BYTES, TOO_MANY_RECORDS,
    TOO_MANY_NONCRITICAL, UNSUPPORTED_SUITE
}
```

### 5.3 Parser algorithm

```text
parse(bytes):
  if size > MAX_FILE_BYTES            -> Malformed(TOO_LARGE)
  if size < 370                       -> Malformed(TOO_SHORT)
  if bytes[0..8] != MAGIC             -> Malformed(BAD_MAGIC)
  major = bytes[8]; minor = bytes[9]
  if major != 1                       -> UnsupportedVersion(major, minor)
  if u16(bytes[10..12]) != 0          -> Malformed(BAD_FLAGS)

  pos = 12; expected order = [FILE_INFO, OWNER_KEY, WRAPPED_SHARE, RECORD*, SIGNATURE]
  loop:
    require pos + 6 <= size                         else TRUNCATED_SECTION
    type = u16(pos); len = u32(pos+2) as Long       // never as Int
    require len <= size - pos - 6                   else TRUNCATED_SECTION  (overflow-safe)
    if type in 0x8000..0xFFFE: count++; pos += 6 + len; continue   // non-critical, bounded by MAX_NONCRITICAL
    check type against expected order and exact length for fixed sections
    RECORD: require len in 32+16 .. MAX_RECORD_SECTION; ct_len == len - 32; no allocation before this passes
    record section start offsets so signedBytes = bytes[0 until signatureSectionStart]
    pos += 6 + len
  require SIGNATURE section ends exactly at size    else TRAILING_BYTES
  validate record_count, uniqueness, meta record presence, reserved bytes, suite id
  return Ok(...)
```

The parser has no recursion, no dynamic allocation sized by an unvalidated field, and uses `Long` arithmetic for every offset calculation.

### 5.4 Builder

`build` assembles sections in order into a pre-sized `ByteArray`, computes the signature over `Ctx.FILE_SIG ‖ bytes[0 until sigStart]`, and appends the `SIGNATURE` section. After building, `build` **re-parses its own output** and throws if it is not `Ok` (an internal sanity check that costs microseconds).

## 6. `core/protocol` (shared contract)

### 6.1 DTO conventions

All DTOs are `@Serializable`. Those without secrets or tokens are data classes; the rest are plain classes, so `toString()` cannot print them. Request bodies with secrets are written by the client through `SecretBodies` (ADR-016). `docs/api/openapi.yaml` is the authority on the field list; section 6.3 shows the main ones. Binary fields are `String` (Base64url). UUIDs are `String`. Timestamps are ISO-8601 UTC strings. Unknown JSON keys are ignored on read; required keys missing are errors.

### 6.2 Signing strings

Three kinds of signed message exist. Each is built by one function in `core/protocol`, used by both sides.

| Purpose | Message |
|---|---|
| Authentication | `Ctx.AUTH ‖ challenge(32) ‖ device_id(16)` |
| Unlock | `Ctx.UNLOCK ‖ challenge(32) ‖ delegation_id(16) ‖ device_id(16)` |
| Sensitive operation | `Ctx.OP ‖ challenge(32) ‖ device_id(16) ‖ u8(len(method)) ‖ method ‖ u16(len(path)) ‖ path ‖ SHA-256(body)` |

**Sensitive operations** (create delegation, revoke, revoke-all, delete account) require headers `X-KS-Challenge` and `X-KS-Signature` in addition to the bearer token. The server issues the challenge through `POST /v1/auth/challenge` with `purpose="op"`. This binds the request body to a fresh single-use challenge and to the device key, so a stolen session token cannot perform these actions, and a captured request cannot be replayed.

*Refinement of the HLD ERD:* `CHALLENGE` gains a `purpose` column (`auth`, `unlock`, `op`) and `delegation_id` becomes nullable.

### 6.3 Main DTOs

```kotlin
@Serializable class RegisterAccountRequest(val email: String, val password: String)
@Serializable class RegisterDeviceRequest(val signPub: String, val agreePub: String,
    val replacesDeviceId: String? = null)   // declares a replacement device (FR-073)
@Serializable class LoginRequest(val email: String, val password: String)
@Serializable class BootstrapSession(val accountId: String, val accessToken: String, val expiresInSeconds: Int)
@Serializable class ChallengeRequest(val purpose: String, val deviceId: String? = null,
    val delegationId: String? = null)   // deviceId required for purpose=auth; delegationId for purpose=unlock
@Serializable class ChallengeResponse(val challenge: String, val expiresInSeconds: Int)
@Serializable class TokenRequest(val deviceId: String, val challenge: String, val signature: String)
@Serializable class TokenResponse(val accessToken: String, val expiresInSeconds: Int)

@Serializable class LookupResponse(val accountId: String, val deviceId: String,
    val signPub: String, val agreePub: String, val fingerprint: String)

@Serializable class CreateDelegationRequest(
    val fileId: String, val delegateId: String, val delegateDeviceId: String,
    val expiresAt: String?, val useLimit: Int?, val shareTtlSeconds: Int,
    val authorityShare: String,        // plaintext share over TLS; Authority encrypts at rest
    val pairingCode: String )          // plaintext over TLS; Authority stores a keyed hash only
@Serializable class DelegationView(val id: String, val fileId: String, val ownerId: String,
    val delegateId: String, val delegateDeviceId: String, val state: String,
    val expiresAt: String?, val useLimit: Int?, val useCount: Int, val createdAt: String)

@Serializable class RedeemRequest(val code: String)
@Serializable class UnlockRequest(val delegationId: String, val challenge: String, val signature: String)
@Serializable class UnlockResponse(val ephemeralPub: String, val nonce: String,
    val ciphertext: String, val ttlSeconds: Int, val serverTime: String)
@Serializable class AuditEventDto(val id: String, val delegationId: String, val type: String,
    val deviceId: String?, val occurredAt: String)
@Serializable class ErrorResponse(val code: String, val message: String)
```

The Authority **does** receive `authority_share` and the pairing code in plaintext inside TLS; it never receives `file_share` or the file key. This matches SEC-006. The pairing code is hashed server-side with the server pepper, so the client cannot supply a hash.

## 7. `android/core-database` (Room)

### 7.1 Entities

```kotlin
@Entity(tableName = "vault")
data class VaultEntity(
    @PrimaryKey val vaultId: ByteArray,       // 16
    val name: String,
    val kdfSalt: ByteArray, val kdfMemKiB: Int, val kdfIters: Int, val kdfPar: Int,
    val vkByPwNonce: ByteArray, val vkByPwBox: ByteArray,
    val vkByBioNonce: ByteArray?, val vkByBioBox: ByteArray?,
    val createdAt: Long )

@Entity(tableName = "credential", foreignKeys = [ForeignKey(VaultEntity::class, ["vaultId"], ["vaultId"], onDelete = CASCADE)],
        indices = [Index("vaultId")])
data class CredentialEntity(
    @PrimaryKey val recordId: ByteArray,
    val vaultId: ByteArray, val nonce: ByteArray, val ciphertext: ByteArray,
    val createdAt: Long, val modifiedAt: Long )

@Entity(tableName = "imported_file")
data class ImportedFileEntity(
    @PrimaryKey val fileId: ByteArray, val delegationId: String, val ownerId: String,
    val relativePath: String, val lastKnownState: String, val lastCheckedAt: Long, val importedAt: Long )

@Entity(tableName = "pending_audit")
data class PendingAuditEntity(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val eventId: String, val delegationId: String, val type: String, val occurredAt: Long, val attempts: Int )
```

Notes:

- The credential **label is inside the encrypted payload**, so the `credential` table exposes nothing searchable. Search (FR-014) happens in memory over decrypted payloads while unlocked.
- `pending_audit` holds fill events waiting for upload. WorkManager retries with exponential backoff. Entries contain no secrets.
- `exportSchema = true`. Migrations are explicit; `fallbackToDestructiveMigration` is **forbidden** (a destructive migration would delete the owner's vault).

### 7.2 Atomic writes (NFR-011)

- Room operations that change multiple rows run in `@Transaction` blocks.
- File storage for imported `.identity` files writes to `<name>.tmp`, calls `fsync`, then renames atomically. The `imported_file` row is inserted only after the rename.

## 8. `android/core-domain`

### 8.1 Models

```kotlin
data class Credential(val recordId: ByteArray, val label: String, val username: String,
                      val password: SecretBytes, val target: Target, val notes: String)
sealed interface Target {
    data class AndroidPackage(val packageName: String, val certSha256: List<String>) : Target
    data class WebDomain(val registrableDomain: String) : Target
}
enum class DelegationState { PENDING, ACTIVE, SUSPENDED, EXPIRED, REVOKED }
data class DelegationPolicy(val expiresAt: Instant?, val useLimit: Int?, val shareTtl: Duration)
```

### 8.2 Repository interfaces

```kotlin
interface VaultRepository {
    suspend fun create(name: String, header: VaultHeader)
    suspend fun header(vaultId: UUID): VaultHeader
    suspend fun listCredentialBoxes(vaultId: UUID): List<StoredRecord>
    suspend fun upsert(record: StoredRecord)
    suspend fun delete(recordId: ByteArray)
}
interface AuthorityApi { /* one suspend function per endpoint in HLD section 9, returning ApiResult<T> */ }
interface FileStore { suspend fun save(fileId: ByteArray, bytes: ByteArray): String; suspend fun load(path: String): ByteArray; suspend fun delete(path: String) }
interface SessionStore { /* in-memory only */ }
```

### 8.3 Session manager

```kotlin
class UnlockedVault(val vaultId: UUID, val vk: SecretBytes, val credentials: List<Credential>)
class UnlockedFile(val fileId: ByteArray, val delegationId: UUID, val fk: SecretBytes,
                   val credentials: List<Credential>, val expiresAt: Instant)

class SessionManager(clock: Clock, scope: CoroutineScope) {
    val vault: StateFlow<UnlockedVault?>
    val files: StateFlow<Map<UUID, UnlockedFile>>
    fun openVault(v: UnlockedVault); fun lockVault()
    fun openFile(f: UnlockedFile)         // schedules wipe at f.expiresAt
    fun closeFile(delegationId: UUID); fun lockAll()
}
```

`lockAll()` closes every `SecretBytes` and clears every credential's password. It is called on: user lock, inactivity timeout, background grace expiry, TTL expiry, revocation notice, and process low-memory trim. `SessionManager` is a singleton held by Hilt; no secret is ever stored in a `ViewModel` field outside `SessionManager`'s objects.

### 8.4 Use cases

Each use case is a class with `suspend operator fun invoke(...)`: `Result<T, E>`.

| Use case | Inputs | Output | Requirements |
|---|---|---|---|
| `RegisterAccount` | email, password | account | FR-001 |
| `RegisterDevice` | account | device ids | FR-002, FR-003 |
| `SignIn` | email, password | session | FR-004 |
| `CreateVault` | name, master password | vault id | FR-010 |
| `UnlockVault` | password or biometric | `UnlockedVault` | FR-015 |
| `SaveCredential` / `DeleteCredential` | credential | unit | FR-012, FR-013 |
| `ExportIdentityFile` | selection, delegate, policy | file bytes + pairing code | FR-020 to FR-023, FR-030, FR-031 |
| `RevokeDelegation` / `RevokeAll` | id | unit | FR-034 to FR-037 |
| `ImportIdentityFile` | URI | imported file | FR-040, FR-025, FR-026 |
| `RedeemDelegation` | file id, code | state | FR-071 |
| `UnlockFile` | file id | `UnlockedFile` | FR-041 to FR-044 |
| `ReportAutofillEvent` | event | unit | FR-051 |
| `ListDelegations` / `GetAudit` | filters | lists | FR-052 |

### 8.5 `ExportIdentityFile` algorithm

```text
Input: vault (unlocked), selected recordIds, delegateEmail, policy
1. require vault unlocked; selected non-empty; policy valid (ttl 60..900 s; expiresAt in future)
2. lookup = api.lookup(delegateEmail)                       // delegate id, device id, agree pub, fingerprint
3. show fingerprint; user confirms (UI step, outside use case)
4. fileId = random(16)
5. (fileShare, authShare) = KeySplitter.newShares()
6. fk = KeySplitter.deriveFileKey(fileId, fileShare, authShare)
7. for each selected record: payload = decrypt with VK (scope LOCAL)
        re-encrypt under fk (scope FILE, ownerId=fileId), fresh nonce
   plus meta record with recordId = 0x00*16 and display_name
8. wrapped = Ecies.seal(lookup.agreePub, fileShare, salt=fileId, aad=KSW1‖fileId‖delegateId)
9. unsigned = UnsignedIdentityFile(info, ownerSignPub, wrapped, records)
10. bytes = codec.build(unsigned, deviceKeyStore.signer(account))   // biometric prompt happens here
11. code = PairingCode.generate()
12. challenge = api.challenge(purpose=op); sig = signer.sign(opMessage(...))
13. api.createDelegation(fileId, delegate..., policy, authShare, code, sig)  // if this fails, abort: no file is returned
14. zero fileShare, authShare, fk, all payload buffers
15. return (bytes, code, delegationId)
```

**Ordering rule:** the Authority call (step 13) happens **before** the file is handed to the user. A file that exists without a server-side share would be undecryptable and confusing; the reverse (server record without a file) is harmless and is cleaned up by the pairing-expiry sweep.

### 8.6 `UnlockFile` algorithm

```text
1. file = fileStore.load(...); parsed = codec.parse(file)        // already verified at import, re-parse for safety
2. gate = biometricGate.authenticate(...)                        // opens the 10 s Keystore window
3. ch = api.challenge(purpose=unlock, delegationId)
4. sig = signer.sign(unlockMessage(ch, delegationId, deviceId))
5. resp = api.unlock(delegationId, ch, sig)                      // Denied -> map to UI error
6. authShare = Ecies.open(resp envelope, ownPub, agreement, salt=fileId, aad=KSR1‖delegationId‖deviceId)
7. fileShare = Ecies.open(parsed.wrappedShare, ownPub, agreement, salt=fileId, aad=KSW1‖fileId‖delegateId)
8. fk = deriveFileKey(fileId, fileShare, authShare)
9. decrypt each record (scope FILE); skip meta; build Credential list
10. session.openFile(UnlockedFile(..., expiresAt = serverTime + ttl - safetyMargin(10 s)))
11. zero fileShare, authShare
```

A background refresh runs while the session is in use. At `expiresAt - 60 s`, if the delegate is active (autofill used in the last two minutes), the app performs steps 3 to 8 again (requiring a fresh biometric window, so the user may be prompted). If refresh is denied, the session is closed at expiry.

## 9. Presentation Layer (Android)

### 9.1 Pattern

Each screen has a `ViewModel` exposing `StateFlow<UiState>`, consuming `UiEvent`, and emitting one-shot `UiEffect` via `Channel`. ViewModels call use cases only. No ViewModel touches `Keystore`, `Room`, or the network directly.

```kotlin
data class UnlockUiState(val phase: Phase = Phase.Idle, val error: UiError? = null) {
    enum class Phase { Idle, Authenticating, Contacting, Decrypting, Ready }
}
sealed interface UnlockEvent { object Start : UnlockEvent; object Cancel : UnlockEvent }
sealed interface UnlockEffect { object Unlocked : UnlockEffect }
```

### 9.2 Screens and navigation

```mermaid
flowchart LR
    Splash --> Auth[Sign in / Register]
    Auth --> Home
    Home --> VaultList --> VaultDetail --> CredentialEdit
    VaultDetail --> ExportWizard
    ExportWizard --> PairingCode
    Home --> Delegations --> DelegationDetail
    DelegationDetail --> AuditLog
    DelegationDetail --> KillSwitchConfirm
    Home --> SharedWithMe --> UnlockFile
    Home --> Settings
```

| Screen | Feature module | Notes |
|---|---|---|
| Sign in / Register | `feature-auth` | Registers device keys after account creation |
| Vault list, detail | `feature-vault` | Master password creation shows an irrecoverability warning |
| Credential edit | `feature-credentials` | Password field with show/hide for the **owner only**. Generator (stretch) |
| Export wizard | `feature-delegation` | Steps: select credentials, select delegate and confirm fingerprint, policy, authenticate, save file, show pairing code |
| Pairing code | `feature-delegation` | `FLAG_SECURE`. Explains: "tell this code to the delegate; do not send it with the file" |
| Delegations, detail, kill switch | `feature-delegation` | Kill switch reachable in two taps from Home (NFR-021) |
| Audit log | `feature-audit` | Paged, filterable |
| Shared with me | `feature-unlock` | Delegate-mode list of imported files |
| Unlock | `feature-unlock` | Progress phases and clear error messages |
| Settings | `app` | Auto-lock timeout, autofill setup shortcut, account deletion |

**Delegate mode UI rule:** no composable in `feature-unlock` or `feature-autofill` has access to `Credential.password`. Those modules receive a `CredentialSummary(recordId, label, usernameMasked, target)` projection from `core-domain`. This is enforced by types, not discipline (FR-046).

### 9.3 Error to message mapping

| Domain error | User message |
|---|---|
| `Denied` (any unlock denial) | "Access isn't available right now. Contact the person who shared this with you." |
| `Network` | "Can't reach Keystone. Check your connection and try again." |
| `FileMalformed` | "This file can't be read. Ask for a new one." |
| `FileTampered` | "This file appears to have been changed. Ask for a new one." |
| `FileNotForYou` | "This file was shared with a different account." |
| `UnsupportedVersion` | "This file needs a newer version of Keystone." |
| `AuthCancelled` | (no message; return to previous screen) |
| `NoScreenLock` | "Set up a screen lock on this phone to use Keystone." |
| `WrongPassword` | "Incorrect password, or the vault is damaged." |
| `PairingInvalid` | "That code didn't work. Check it, or ask for a new one." |
| `RateLimited` | "Too many attempts. Try again in a few minutes." |

The unlock denial message is deliberately identical for revoked, expired, suspended, and unknown cases, to avoid revealing delegation internals (D8).

## 10. Autofill (`feature-autofill`)

### 10.1 Classes

```kotlin
class KeystoneAutofillService : AutofillService() {
    override fun onFillRequest(req: FillRequest, cancel: CancellationSignal, cb: FillCallback)
    override fun onSaveRequest(req: SaveRequest, cb: SaveCallback)   // always: cb.onFailure("not supported")
}
class FieldClassifier        // finds username and password AutofillIds in a ViewStructure
class TargetResolver         // resolves package + cert hashes or web domain from the request
class TargetMatcher          // credential summaries -> matches
class DatasetFactory         // builds label-only Datasets and the "Unlock" auth dataset
class FillAuthActivity       // FLAG_SECURE; handles per-fill confirmation and unlock
```

### 10.2 Fill algorithm

```text
onFillRequest:
  structure = latest FillContext
  fields = FieldClassifier.find(structure)                   // needs a password field; username optional
  if none: cb.onSuccess(null)
  target = TargetResolver.resolve(structure)
  if no unlocked file sessions: respond with single auth dataset "Unlock Keystone" (IntentSender -> FillAuthActivity)
  matches = TargetMatcher.match(target, sessions.credentialSummaries)
  if matches empty: cb.onSuccess(null)
  build one Dataset per match: presentation = RemoteViews(label), values set only on selection
  for each Dataset: setAuthentication(IntentSender -> FillAuthActivity) so values are supplied only after the user confirms
```

### 10.3 Matching rules (threat model TM-1, AT-08)

| Target | Rule |
|---|---|
| Native app | `callingPackage` equals record package **and** SHA-256 of any current signing certificate (`PackageManager.GET_SIGNING_CERTIFICATES`) is in the record's `cert_sha256` list. Debug builds of target apps are matched through an explicit allowance in the demo configuration only |
| Web | Request web domain, reduced to its registrable domain using a public-suffix list, equals the record's registrable domain **and** scheme is `https` **and** the browser is on a built-in allow-list of browser package names with pinned signing certificates (because a malicious "browser" could report any domain) |
| Ambiguity | Zero matches: nothing shown. More than one: all shown by label |
| Never | Substring matching, prefix matching, or matching across different registrable domains |

If the cert list in a record is empty for a native app, matching **fails** (secure default); the owner is warned at record creation.

### 10.4 Reporting

On each fill the service writes a `PendingAuditEntity` (event type `FILL`) and schedules a unique `WorkManager` job to upload batches. Failure to upload does not affect the fill (FR-051), but the delegate UI shows a banner when events have been pending for over 24 hours.

## 11. `android/core-network`

| Aspect | Design |
|---|---|
| Client | Retrofit with `kotlinx.serialization` converter, OkHttp with `ConnectionSpec.RESTRICTED_TLS`, 10 s connect and 15 s read timeouts |
| Base URL | From build config. Release builds require `https` |
| Auth | `AuthInterceptor` adds `Authorization: Bearer`. On 401 the `Authenticator` performs the device-key challenge flow once and retries |
| Sensitive ops | A `SignedOperationInterceptor` reads an annotation on the endpoint, fetches a challenge, signs the canonical string (section 6.2), and attaches the headers |
| Result type | `ApiResult<T>`: `Ok(T)`, `Denied`, `RateLimited(retryAfter)`, `Conflict`, `NotFound`, `Network`, `Server` |
| Logging | OkHttp logging disabled in release. In debug it redacts `Authorization`, `X-KS-*`, and any JSON field in a deny-list (`authorityShare`, `password`, `pairingCode`, `ciphertext`) |
| Network security config | Release: cleartext off, system CAs only. Debug: adds a development CA, **in a separate `debug` source set** |

## 12. Backend (`backend/authority`)

### 12.1 Package layout

```
dev.keystone.authority
├── Application.kt                   // Ktor module, plugin installation
├── config/                          // AppConfig (env), ServerKeyProvider
├── http/
│   ├── routes/                      // AccountRoutes, DeviceRoutes, AuthRoutes, DelegationRoutes,
│   │                                //  UnlockRoutes, AuditRoutes
│   ├── plugins/                     // Auth, SignedOperation, RateLimit, ErrorMapping, RequestId
│   └── dto mapping
├── service/                         // AccountService, DeviceService, DelegationService, UnlockService, AuditService,
│                                    //  ExpirySweeper
├── domain/                          // DelegationStateMachine, entities, errors
├── persistence/                     // Tables, repositories, Flyway migrations
└── util/                            // Clock, Redactor
```

### 12.2 Database DDL (PostgreSQL)

```sql
CREATE TABLE account (
  id uuid PRIMARY KEY,
  email text NOT NULL UNIQUE,
  password_hash text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE device (
  id uuid PRIMARY KEY,
  account_id uuid NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  sign_pub bytea NOT NULL CHECK (octet_length(sign_pub) = 65),
  agree_pub bytea NOT NULL CHECK (octet_length(agree_pub) = 65),
  fingerprint text NOT NULL,
  registered_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz
);
CREATE INDEX device_account_idx ON device(account_id);

CREATE TABLE delegation (
  id uuid PRIMARY KEY,
  file_id uuid NOT NULL UNIQUE,
  owner_id uuid NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  delegate_id uuid NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  delegate_device_id uuid NOT NULL REFERENCES device(id),
  state text NOT NULL CHECK (state IN ('pending','active','suspended','expired','revoked')),
  expires_at timestamptz,
  use_limit int CHECK (use_limit IS NULL OR use_limit > 0),
  use_count int NOT NULL DEFAULT 0,
  share_ttl_seconds int NOT NULL CHECK (share_ttl_seconds BETWEEN 60 AND 900),
  pairing_hash bytea,
  pairing_attempts int NOT NULL DEFAULT 0,
  pairing_expires_at timestamptz,
  last_release_expires_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  ended_at timestamptz
);
CREATE INDEX delegation_owner_idx ON delegation(owner_id);
CREATE INDEX delegation_delegate_idx ON delegation(delegate_id);

CREATE TABLE authority_share (
  delegation_id uuid PRIMARY KEY REFERENCES delegation(id) ON DELETE CASCADE,
  nonce bytea NOT NULL,
  ciphertext bytea NOT NULL,
  deleted_at timestamptz
);

CREATE TABLE challenge (
  id bytea PRIMARY KEY CHECK (octet_length(id) = 32),
  device_id uuid NOT NULL REFERENCES device(id) ON DELETE CASCADE,
  delegation_id uuid REFERENCES delegation(id) ON DELETE CASCADE,
  purpose text NOT NULL CHECK (purpose IN ('auth','unlock','op')),
  expires_at timestamptz NOT NULL,
  consumed boolean NOT NULL DEFAULT false
);

CREATE TABLE session (
  token_hash bytea PRIMARY KEY,
  account_id uuid NOT NULL REFERENCES account(id) ON DELETE CASCADE,
  device_id uuid NOT NULL REFERENCES device(id) ON DELETE CASCADE,
  expires_at timestamptz NOT NULL
);

CREATE TABLE audit_event (
  id uuid PRIMARY KEY,
  delegation_id uuid NOT NULL REFERENCES delegation(id) ON DELETE CASCADE,
  event_type text NOT NULL,
  device_id uuid,
  occurred_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_delegation_idx ON audit_event(delegation_id, occurred_at);

-- Audit tables are append-only at the database level (FR-053):
REVOKE UPDATE, DELETE ON audit_event FROM keystone_app;
```

The application connects as a role (`keystone_app`) that has no `UPDATE` or `DELETE` on `audit_event`. Account deletion cascades through a separate maintenance role that performs the cascading deletion inside a transaction (NFR-041).

### 12.3 State machine implementation

```kotlin
object DelegationStateMachine {
    private val allowed: Map<DelegationState, Set<DelegationState>> = mapOf(
        PENDING   to setOf(ACTIVE, REVOKED, EXPIRED),
        ACTIVE    to setOf(SUSPENDED, EXPIRED, REVOKED),
        SUSPENDED to setOf(REVOKED, EXPIRED),
        EXPIRED   to emptySet(), REVOKED to emptySet() )
    fun canMove(from: DelegationState, to: DelegationState) = to in allowed.getValue(from)
}
```

Every state change in the codebase goes through `DelegationService.transition(id, expectedFrom, to)`, which executes a single conditional update:

```sql
UPDATE delegation SET state = :to, ended_at = CASE WHEN :to IN ('expired','revoked') THEN now() END
WHERE id = :id AND state = :expectedFrom;     -- affected rows = 0 means a concurrent change; caller re-reads
```

Entering `expired` or `revoked` also overwrites and marks the share in the same transaction:

```sql
UPDATE authority_share SET ciphertext = ''::bytea, nonce = ''::bytea, deleted_at = now() WHERE delegation_id = :id;
```

### 12.4 Unlock transaction

```text
POST /v1/unlock  (session-authenticated, device = session.device)
BEGIN (READ COMMITTED)
  1. UPDATE challenge SET consumed = true
        WHERE id = :c AND consumed = false AND expires_at > now()
          AND device_id = :device AND purpose = 'unlock' AND delegation_id = :d
        RETURNING id;                                    -- 0 rows -> deny (replayed, expired, wrong device)
  2. verify signature(unlockMessage(c, d, device), device.sign_pub)   -- fail -> deny (challenge stays consumed)
  3. SELECT * FROM delegation WHERE id = :d FOR UPDATE;               -- serialises with revoke
  4. require state = 'active' AND delegate_device_id = :device
         AND (expires_at IS NULL OR expires_at > now())
         AND (use_limit IS NULL OR use_count < use_limit OR is_refresh)
         -- is_refresh := last_release_expires_at IS NOT NULL AND now() < last_release_expires_at
     else deny (and, if expires_at passed, transition to expired + delete share)
  5. share = AES-GCM-open(serverKey, authority_share, aad = KSS1 ‖ delegation_id)
  6. envelope = Ecies.seal(device.agree_pub, share, salt = file_id,
                           aad = KSR1 ‖ delegation_id ‖ device_id)
  7. UPDATE delegation SET use_count = use_count + (is_refresh ? 0 : 1),
                           last_release_expires_at = now() + share_ttl
  8. INSERT audit_event (UNLOCK_GRANTED)
COMMIT
respond 200 { envelope, ttl, serverTime }
```

On every **deny** path the Authority writes an audit event with the specific cause, after the transaction, and returns the same response body, status `403`, and a response delay padded to a fixed minimum (constant-time-class behaviour, SEC-015 and D8).

**Refresh vs. new unlock:** a request arriving before the previous release's TTL has run out is a *refresh* and does not consume a use. This keeps `use_limit` meaning "number of unlock sessions" (FR-038) rather than "number of 5-minute renewals". (Design decision DD-1; recorded in ADR-013.)

### 12.5 Create delegation and redeem

```text
POST /v1/delegations (signed operation, owner)
  verify op signature; verify delegate_device belongs to delegate and not revoked
  validate policy: ttl 60..900, expiresAt > now, useLimit >= 1
  BEGIN
    INSERT delegation (state = pending, pairing_hash = HMAC(pepper, delegation_id ‖ code),
                       pairing_expires_at = now() + 15 min)
    INSERT authority_share (AES-GCM(serverKey, share, aad = KSS1 ‖ delegation_id))
    INSERT audit_event (DELEGATION_CREATED)
  COMMIT

POST /v1/delegations/{id}/redeem (delegate session)
  BEGIN
    SELECT ... FOR UPDATE
    require state = 'pending' AND caller = delegate AND caller device = delegate_device_id
    require pairing_expires_at > now() AND pairing_attempts < 5
    UPDATE pairing_attempts = pairing_attempts + 1
    if constantTimeEquals(HMAC(pepper, id ‖ code), pairing_hash):
        state -> active; pairing_hash = NULL; audit DELEGATION_ACTIVATED
    else: if attempts + 1 >= 5: state -> revoked (pairing locked); audit PAIRING_FAILED
  COMMIT
```

A locked pairing moves the delegation to `revoked`, so the owner must issue a new file. This is simpler and safer than a separate "locked" state.

### 12.6 Expiry sweep

`ExpirySweeper` runs every 60 s on a single coroutine:

```sql
-- pending: pairing window or policy expiry; active/suspended: policy expiry
UPDATE delegation SET state = 'expired', ended_at = now()
WHERE (state = 'pending'  AND (pairing_expires_at <= now() OR (expires_at IS NOT NULL AND expires_at <= now())))
   OR (state IN ('active','suspended') AND expires_at IS NOT NULL AND expires_at <= now())
RETURNING id;
-- then, for the returned ids, in the same transaction: delete shares + insert audit events
```

Request-time checks in 12.4 already deny expired delegations; the sweep ensures shares are destroyed promptly and state is accurate for the owner's UI. Challenges and sessions past `expires_at` are deleted by the same job.

### 12.7 Device change (FR-073)

On `POST /v1/devices` for an account that already has a non-revoked device:

```text
BEGIN
  INSERT new device
  UPDATE device SET revoked_at = now() WHERE id = :oldDevice          -- if user replaces; see note
  UPDATE delegation SET state = 'suspended'
     WHERE delegate_id = :account AND state = 'active';              -- delegations of this account as delegate
  INSERT audit_event (DELEGATE_DEVICE_CHANGED) per affected delegation
COMMIT
```

Note: an account may legitimately hold several devices (a phone and a tablet). Registering an *additional* device does not suspend anything; only a device registered while the user declares it a **replacement** (a flag in the request; the old device is revoked) does. Delegations are bound to one `delegate_device_id`, so a second device could not unlock them anyway.

### 12.8 Rate limiting

In-memory token buckets (single instance), keyed per IP, per account, and per device.

| Endpoint group | Limit |
|---|---|
| `POST /v1/auth/*`, `POST /v1/accounts` | 10 per minute per IP |
| `POST /v1/unlock/*` | 6 per minute per device, 30 per hour per delegation |
| `POST /v1/delegations/*/redeem` | 5 per 15 minutes per delegation (also enforced by `pairing_attempts`) |
| Others | 120 per minute per account |

Exceeding returns `429` with `Retry-After`. Limits are configuration values, not constants.

### 12.9 Server key provider

```kotlin
interface ServerKeyProvider {
    fun dataKey(): SecretBytes          // 32 bytes, AES-256-GCM, for authority shares
    fun pepper(): SecretBytes           // 32 bytes, HMAC for pairing codes
}
class EnvServerKeyProvider(env: Map<String, String>) : ServerKeyProvider
// reads KEYSTONE_DATA_KEY and KEYSTONE_PEPPER (Base64url); the process refuses to start if missing or the wrong length
```

The keys are loaded once at startup, never logged, never written to the database. Key rotation (versioned key IDs in the stored ciphertext) is a documented future step; the stored `nonce`/`ciphertext` layout reserves nothing for it in the MVP.

### 12.10 Error responses

| Condition | HTTP | `code` |
|---|---|---|
| Malformed request | 400 | `bad_request` |
| Missing or invalid session | 401 | `unauthenticated` |
| Missing or invalid operation signature | 401 | `bad_signature` |
| Not owner or not delegate | 403 | `forbidden` |
| Unlock denied (any reason) | 403 | `denied` |
| Not found *and* caller has no right to know | 404 | `not_found` |
| Invalid state transition | 409 | `conflict` |
| Rate limited | 429 | `rate_limited` |
| Internal | 500 | `internal` (generic message, request ID) |

Authorisation failures on someone else's delegation return `404`, not `403`, so IDs cannot be probed.

## 13. Logging and Redaction

| Rule | Implementation |
|---|---|
| Typed secrets | `SecretBytes` and `Secret<T>` override `toString()`; structured logger refuses to serialise them |
| Field deny-list | Redactor strips `authorityShare`, `password`, `pairingCode`, `ciphertext`, `signature`, `challenge`, `Authorization`, `X-KS-*` from any logged map or JSON |
| Level policy | `DEBUG` never enabled in release builds or production config |
| Crash reporting | None in MVP |
| Static check | Detekt custom rule: ban `Log.*`, `println`, and `Timber` calls whose arguments include a `SecretBytes` or a `Credential` |

## 14. Testing Hooks and Fakes

| Seam | Production | Test double |
|---|---|---|
| `Clock` | System | `FakeClock` (advance manually) |
| `SecureRandom` | System | Deterministic seeded RNG, **test scope only** |
| `DeviceKeyStore` | Android Keystore | `SoftwareDeviceKeyStore` (JCA keys in memory) |
| `BiometricGate` | BiometricPrompt | `FakeBiometricGate` (programmable results) |
| `AuthorityApi` | Retrofit | In-memory fake Authority built on the real service classes |
| `ServerKeyProvider` | Env | Fixed test keys |
| `FileStore` | Filesystem | In-memory map |

The in-memory fake Authority uses the real `DelegationService` and `UnlockService` over an H2/Testcontainers database. This allows **full end-to-end protocol tests on the JVM** (owner creates, delegate redeems, unlocks, owner revokes, unlock denied) without any device or network.

## 15. Implementation Order

| Step | Deliverable | Depends on |
|---|---|---|
| 1 | `core/crypto` with known-answer tests | none |
| 2 | `core/identity-format` with truncation, bit-flip, and fuzz tests | 1 |
| 3 | `core/protocol` | 1 |
| 4 | Backend: schema, account, device, auth, delegation, unlock, revoke, audit, with JVM end-to-end tests | 1 to 3 |
| 5 | `core-security` and the Keystore key specs, tested on a device | 1 |
| 6 | `core-database`, `core-domain` use cases for the vault | 1, 5 |
| 7 | Owner UI: auth, vault, credentials | 6 |
| 8 | Export wizard, delegations, kill switch | 2, 4, 7 |
| 9 | Import, redeem, unlock | 8 |
| 10 | Autofill service and demo site | 9 |
| 11 | Audit UI and reporting | 10 |
| 12 | Hardening: security test suite, lint rules, docs | all |

Steps 1 to 4 can be completed and demonstrated with **no Android code at all**: a JVM test that runs the full protocol. This is the most valuable early milestone and an excellent evidence artefact.

## 16. Traceability

| Requirement group | LLD sections |
|---|---|
| FR-001 to FR-005 | 4.1, 6.2, 8.4, 12.2, 12.7 |
| FR-010 to FR-017 | 3.6, 7, 8.4, 9 |
| FR-020 to FR-027 | 3.4, 5, 8.5 |
| FR-030 to FR-039 | 8.5, 12.3, 12.5, 12.6 |
| FR-040 to FR-047 | 5.3, 8.6, 10 |
| FR-050 to FR-053 | 7.1, 10.4, 12.2 |
| FR-070 to FR-074 | 12.5, 12.7 |
| SEC-001 to SEC-004 | 3.2 to 3.4 |
| SEC-005 to SEC-007, SEC-018 | 3.5, 8.5, 12.4, 12.9 |
| SEC-008, SEC-012, SEC-013 | 3.1, 4 |
| SEC-009, SEC-015 | 6.2, 12.4, 12.8 |
| SEC-010 | 11 |
| SEC-014 | 13 |
| SEC-019 | 5.2, 5.4 |
| NFR-011, NFR-012 | 7.2, 12.3, 12.4 |
| NFR-030 to NFR-034 | 2, 14 |

## 17. Additions and Corrections Raised by this Document

Items L-1 to L-7 have been folded back into the earlier documents (HLD v0.2, SRS v0.4, threat model v0.2, crypto design v0.2). Items L-8 to L-11 came from writing the OpenAPI specification; the HLD, LLD, and crypto design are updated.

| # | Change | Document |
|---|---|---|
| L-1 | Add `core/protocol` module | `HLD.md` section 5.1 |
| L-2 | `CHALLENGE` gains `purpose`; `delegation_id` nullable. `DELEGATION` gains `last_release_expires_at` | `HLD.md` ERD |
| L-3 | Sensitive operations signed with a challenge-bound signature (`X-KS-*` headers) | `HLD.md` section 9 |
| L-4 | Authentication uses a 10 s Keystore validity window because `KeyAgreement` cannot use `CryptoObject`. ADR-012 | `03-crypto-design.md` 5.3 |
| L-5 | Refreshes within TTL do not consume `use_limit`. ADR-013 | `01-SRS.md` FR-038 clarification |
| L-6 | Exceeding pairing attempts moves the delegation to `revoked` (no separate locked state) | `docs/02-threat-model.md`, FR-072 wording |
| L-7 | Replacement-device flag on device registration | `01-SRS.md` FR-073 |
| L-8 | `POST /auth/login` and a bootstrap token (scope `device_registration`) so a user with no registered device can register one | `HLD.md` section 9 (done), OpenAPI |
| L-9 | `GET /delegations/{id}` returns the owner's registered signing key; `GET /delegations` lists by role | `HLD.md` section 9 (done), OpenAPI |
| L-10 | Audit events uploaded in batches (`events` array, client-generated ids for idempotency) | OpenAPI |
| L-11 | Device fingerprint defined as the first 16 bytes of SHA-256(`signPub` followed by `agreePub`), grouped as eight hex quads | OpenAPI (`Fingerprint`), `docs/03-crypto-design.md` |

## 18. Open Issues

| # | Issue | Resolve by |
|---|---|---|
| LL-1 | Confirm that creating a delegation and creating the pairing code in one request is acceptable, versus a separate re-issue-code endpoint for expired pairing windows. | OpenAPI draft |
| LL-2 | Public-suffix list source and update strategy for web matching. | Autofill spike |
| LL-3 | Browser allow-list contents and signing-certificate hashes for the demo. | Autofill spike |
| LL-4 | Whether `SessionManager` should persist an "unlocked until" hint across process death (currently no: a process death locks everything). | Usability review |
| LL-5 | Detekt custom rules to implement: banned clipboard use, banned secret logging. | Step 12 |
| LL-6 | The Authority receives `authority_share` in plaintext inside TLS at creation. Evaluate encrypting it to a server public key as well. Probably unnecessary for the MVP. | Security review |
