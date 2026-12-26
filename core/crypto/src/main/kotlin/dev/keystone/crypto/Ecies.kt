package dev.keystone.crypto

import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import javax.crypto.KeyAgreement

/** ECDH with a private key that never leaves its holder (for example the Android Keystore). */
public interface KeyAgreementProvider {
    /** Returns the raw shared secret Z. */
    public fun agree(peerPublicUncompressed: ByteArray): SecretBytes
}

/**
 * Ephemeral-static ECDH on P-256, HKDF-SHA-256, AES-256-GCM (03 section 5.1).
 * The ephemeral private key is dropped after use; JCA gives no reliable way to zero it.
 */
public class Ecies(private val aead: Aead, private val hkdf: Hkdf, private val rng: SecureRandom) {
    public class Envelope(public val ephemeralPub: ByteArray, public val box: SealedBox)

    public fun seal(recipientPub: ByteArray, plaintext: SecretBytes, salt: ByteArray, aad: ByteArray): Envelope {
        val recipient = P256.publicKey(recipientPub)
        val ephemeral = generate()
        val ephemeralPub = P256.encode((ephemeral.public as ECPublicKey).w)
        val agreement = KeyAgreement.getInstance("ECDH")
        agreement.init(ephemeral.private)
        agreement.doPhase(recipient, true)
        val box = SecretBytes.of(agreement.generateSecret()).use { shared ->
            wrapKey(shared, salt, ephemeralPub, recipientPub).use { key ->
                plaintext.withBytes { aead.seal(key, it, aad) }
            }
        }
        return Envelope(ephemeralPub, box)
    }

    /** Returns null if the envelope is invalid or was not sealed to this recipient, salt and AAD. */
    public fun open(
        envelope: Envelope,
        recipientPub: ByteArray,
        agreement: KeyAgreementProvider,
        salt: ByteArray,
        aad: ByteArray,
    ): SecretBytes? {
        try {
            P256.publicKey(envelope.ephemeralPub)
        } catch (_: CryptoError.InvalidKeyMaterial) {
            return null
        }
        val plaintext = agreement.agree(envelope.ephemeralPub).use { shared ->
            wrapKey(shared, salt, envelope.ephemeralPub, recipientPub).use { aead.open(it, envelope.box, aad) }
        }
        return plaintext?.let { SecretBytes.of(it) }
    }

    private fun wrapKey(shared: SecretBytes, salt: ByteArray, ephemeralPub: ByteArray, recipientPub: ByteArray) =
        hkdf.derive(shared, salt, Ctx.WRAP + ephemeralPub + recipientPub)

    private fun generate(): KeyPair =
        try {
            val generator = KeyPairGenerator.getInstance("EC")
            generator.initialize(ECGenParameterSpec(P256.CURVE_NAME), rng)
            generator.generateKeyPair()
        } catch (e: RuntimeException) {
            throw CryptoError.RngFailure(e)
        }
}
