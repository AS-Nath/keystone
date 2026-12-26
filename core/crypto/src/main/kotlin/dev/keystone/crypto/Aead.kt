package dev.keystone.crypto

import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

public class SealedBox(public val nonce: ByteArray, public val ciphertextAndTag: ByteArray)

public interface Aead {
    /** Encrypts with a fresh random nonce. */
    public fun seal(key: SecretBytes, plaintext: ByteArray, aad: ByteArray): SealedBox

    /** Returns null if authentication fails or the box is malformed. */
    public fun open(key: SecretBytes, box: SealedBox, aad: ByteArray): ByteArray?
}

/** AES-256-GCM with a 96-bit nonce and a 128-bit tag. */
public class AesGcm(private val rng: SecureRandom = SecureRandom()) : Aead {
    override fun seal(key: SecretBytes, plaintext: ByteArray, aad: ByteArray): SealedBox {
        val nonce = randomBytes(NONCE_BYTES, rng)
        val cipher = cipher(Cipher.ENCRYPT_MODE, key, nonce, aad)
        return SealedBox(nonce, cipher.doFinal(plaintext))
    }

    override fun open(key: SecretBytes, box: SealedBox, aad: ByteArray): ByteArray? {
        if (box.nonce.size != NONCE_BYTES || box.ciphertextAndTag.size < TAG_BYTES) return null
        val cipher = cipher(Cipher.DECRYPT_MODE, key, box.nonce, aad)
        return try {
            cipher.doFinal(box.ciphertextAndTag)
        } catch (_: AEADBadTagException) {
            null
        }
    }

    private fun cipher(mode: Int, key: SecretBytes, nonce: ByteArray, aad: ByteArray): Cipher {
        if (key.size != KEY_BYTES) throw CryptoError.InvalidKeyMaterial()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        key.withBytes { cipher.init(mode, SecretKeySpec(it, "AES"), GCMParameterSpec(TAG_BYTES * 8, nonce)) }
        cipher.updateAAD(aad)
        return cipher
    }

    private companion object {
        const val KEY_BYTES = 32
        const val NONCE_BYTES = 12
        const val TAG_BYTES = 16
    }
}
