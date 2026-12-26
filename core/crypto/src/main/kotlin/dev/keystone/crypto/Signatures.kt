package dev.keystone.crypto

import org.bouncycastle.crypto.signers.PlainDSAEncoding
import org.bouncycastle.crypto.signers.StandardDSAEncoding
import java.io.IOException
import java.math.BigInteger
import java.security.GeneralSecurityException
import java.security.Signature

/** Signs with ECDSA P-256 / SHA-256 and returns the 64-byte P1363 form. */
public interface Signer {
    public fun sign(message: ByteArray): ByteArray
}

public interface SignatureVerifier {
    public fun verify(publicUncompressed: ByteArray, message: ByteArray, sigP1363: ByteArray): Boolean
}

/** Converts between DER (JCA, Android Keystore) and P1363 `r ‖ s` (wire and file formats). */
public object EcdsaEncoding {
    public const val P1363_BYTES: Int = 64

    /** Rejects non-canonical DER. */
    public fun derToP1363(der: ByteArray): ByteArray {
        val (r, s) = try {
            StandardDSAEncoding.INSTANCE.decode(P256.order, der).also { checkRange(it) }
        } catch (_: IOException) {
            throw CryptoError.InvalidParameters()
        } catch (_: IllegalArgumentException) {
            throw CryptoError.InvalidParameters()
        }
        return PlainDSAEncoding.INSTANCE.encode(P256.order, r, s)
    }

    public fun p1363ToDer(signature: ByteArray): ByteArray {
        if (signature.size != P1363_BYTES) throw CryptoError.InvalidParameters()
        val r = BigInteger(1, signature.copyOfRange(0, 32))
        val s = BigInteger(1, signature.copyOfRange(32, 64))
        checkRange(arrayOf(r, s))
        return StandardDSAEncoding.INSTANCE.encode(P256.order, r, s)
    }

    /** r and s must both be in 1 until n. */
    private fun checkRange(values: Array<BigInteger>) {
        if (values.any { it.signum() <= 0 || it >= P256.order }) throw CryptoError.InvalidParameters()
    }
}

public class EcdsaP256Verifier : SignatureVerifier {
    override fun verify(publicUncompressed: ByteArray, message: ByteArray, sigP1363: ByteArray): Boolean =
        try {
            val verifier = Signature.getInstance("SHA256withECDSA")
            verifier.initVerify(P256.publicKey(publicUncompressed))
            verifier.update(message)
            verifier.verify(EcdsaEncoding.p1363ToDer(sigP1363))
        } catch (_: CryptoError) {
            false
        } catch (_: GeneralSecurityException) {
            false
        }
}
