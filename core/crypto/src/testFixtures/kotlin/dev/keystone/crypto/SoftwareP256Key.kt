package dev.keystone.crypto

import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECPrivateKeySpec
import javax.crypto.KeyAgreement

/** In-memory stand-in for a Keystore key. For tests only. */
public class SoftwareP256Key private constructor(
    private val privateKey: PrivateKey,
    public val publicKey: ByteArray,
) :
    KeyAgreementProvider,
    Signer {
    public override fun agree(peerPublicUncompressed: ByteArray): SecretBytes {
        val agreement = KeyAgreement.getInstance("ECDH")
        agreement.init(privateKey)
        agreement.doPhase(P256.publicKey(peerPublicUncompressed), true)
        return SecretBytes.of(agreement.generateSecret())
    }

    public override fun sign(message: ByteArray): ByteArray {
        val signature = Signature.getInstance("SHA256withECDSA")
        signature.initSign(privateKey)
        signature.update(message)
        return EcdsaEncoding.derToP1363(signature.sign())
    }

    public companion object {
        public fun generate(): SoftwareP256Key {
            val generator = KeyPairGenerator.getInstance("EC")
            generator.initialize(ECGenParameterSpec(P256.CURVE_NAME))
            val pair = generator.generateKeyPair()
            return SoftwareP256Key(pair.private as ECPrivateKey, P256.encode((pair.public as ECPublicKey).w))
        }

        /** For published vectors. [publicKey] is not checked against the scalar. */
        public fun fromScalar(scalar: ByteArray, publicKey: ByteArray): SoftwareP256Key {
            val spec = ECPrivateKeySpec(BigInteger(1, scalar), P256.parameters())
            return SoftwareP256Key(KeyFactory.getInstance("EC").generatePrivate(spec), publicKey)
        }
    }
}
