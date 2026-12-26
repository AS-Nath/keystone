package dev.keystone.crypto

import org.bouncycastle.asn1.x9.ECNamedCurveTable
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.PublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec

/** P-256 public keys in uncompressed SEC1 form: `0x04 ‖ X(32) ‖ Y(32)`. */
public object P256 {
    public const val PUBLIC_KEY_BYTES: Int = 65
    public const val CURVE_NAME: String = "secp256r1"

    private val curve = ECNamedCurveTable.getByName(CURVE_NAME)

    internal val order: BigInteger get() = curve.n

    /** Rejects wrong lengths, other encodings, the point at infinity and points off the curve. */
    public fun publicKey(uncompressed: ByteArray): PublicKey {
        if (uncompressed.size != PUBLIC_KEY_BYTES || uncompressed[0] != 0x04.toByte()) {
            throw CryptoError.InvalidKeyMaterial()
        }
        val point = try {
            curve.curve.decodePoint(uncompressed)
        } catch (_: IllegalArgumentException) {
            throw CryptoError.InvalidKeyMaterial()
        }
        if (point.isInfinity || !point.isValid) throw CryptoError.InvalidKeyMaterial()
        val affine = ECPoint(point.affineXCoord.toBigInteger(), point.affineYCoord.toBigInteger())
        return KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(affine, parameters()))
    }

    public fun encode(point: ECPoint): ByteArray =
        byteArrayOf(0x04) + fixed(point.affineX) + fixed(point.affineY)

    public fun parameters(): ECParameterSpec {
        val parameters = AlgorithmParameters.getInstance("EC")
        parameters.init(ECGenParameterSpec(CURVE_NAME))
        return parameters.getParameterSpec(ECParameterSpec::class.java)
    }

    private fun fixed(value: BigInteger): ByteArray {
        val raw = value.toByteArray()
        val out = ByteArray(32)
        val length = minOf(raw.size, 32)
        raw.copyInto(out, 32 - length, raw.size - length)
        return out
    }
}
