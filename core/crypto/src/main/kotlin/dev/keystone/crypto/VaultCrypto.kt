package dev.keystone.crypto

import java.nio.ByteBuffer
import java.security.SecureRandom

/** Stored in the clear. Everything that affects unwrapping is bound into the AAD. */
public class VaultHeader(
    public val vaultId: ByteArray,
    public val kdfSalt: ByteArray,
    public val kdfParams: Argon2idParams,
    public val vkWrappedByPassword: SealedBox,
    public val vkWrappedByBiometric: SealedBox?,
)

/** The master-password path. The biometric path lives in `core-security`. */
public class VaultCrypto(private val kdf: PasswordKdf, private val aead: Aead, private val rng: SecureRandom) {
    /** Returns the header and the new vault key, which the caller closes. */
    public fun createVault(
        password: CharArray,
        params: Argon2idParams = Argon2idParams.DEFAULT,
    ): Pair<VaultHeader, SecretBytes> {
        val vaultKey = SecretBytes.random(KEY_BYTES, rng)
        val vaultId = randomBytes(ID_BYTES, rng)
        return wrap(password, vaultId, params, vaultKey, biometric = null) to vaultKey
    }

    /** Returns null for a wrong password or a tampered header. */
    public fun unlockWithPassword(header: VaultHeader, password: CharArray): SecretBytes? {
        val aad = aad(header.vaultId, header.kdfParams, header.kdfSalt)
        val vaultKey = kdf.derive(password, header.kdfSalt, header.kdfParams).use { kek ->
            aead.open(kek, header.vkWrappedByPassword, aad)
        }
        return vaultKey?.let { SecretBytes.of(it) }
    }

    /** New salt and wrapping; the vault key and the records do not change. Null if [old] is wrong. */
    public fun changePassword(header: VaultHeader, old: CharArray, new: CharArray): VaultHeader? =
        unlockWithPassword(header, old)?.use {
            wrap(new, header.vaultId, header.kdfParams, it, header.vkWrappedByBiometric)
        }

    public fun rewrapParams(header: VaultHeader, password: CharArray, newParams: Argon2idParams): VaultHeader? =
        unlockWithPassword(header, password)?.use {
            wrap(password, header.vaultId, newParams, it, header.vkWrappedByBiometric)
        }

    private fun wrap(
        password: CharArray,
        vaultId: ByteArray,
        params: Argon2idParams,
        vaultKey: SecretBytes,
        biometric: SealedBox?,
    ): VaultHeader {
        val salt = randomBytes(SALT_BYTES, rng)
        val box = kdf.derive(password, salt, params).use { kek ->
            vaultKey.withBytes { aead.seal(kek, it, aad(vaultId, params, salt)) }
        }
        return VaultHeader(vaultId, salt, params, box, biometric)
    }

    private fun aad(vaultId: ByteArray, params: Argon2idParams, salt: ByteArray): ByteArray {
        val encoded = ByteBuffer.allocate(12)
            .putInt(params.memoryKiB)
            .putInt(params.iterations)
            .putInt(params.parallelism)
            .array()
        return Ctx.AAD_VKWRAP.toByteArray() + vaultId + encoded + salt
    }

    private companion object {
        const val KEY_BYTES = 32
        const val ID_BYTES = 16
        const val SALT_BYTES = 16
    }
}
