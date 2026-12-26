package dev.keystone.crypto

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters

public interface Hkdf {
    public fun derive(ikm: SecretBytes, salt: ByteArray, info: ByteArray, length: Int = 32): SecretBytes
}

/** HKDF-SHA-256 (RFC 5869). */
public class HkdfSha256 : Hkdf {
    override fun derive(ikm: SecretBytes, salt: ByteArray, info: ByteArray, length: Int): SecretBytes {
        require(length in 1..MAX_LENGTH) { "length must be in 1..$MAX_LENGTH" }
        val generator = HKDFBytesGenerator(SHA256Digest())
        ikm.withBytes { generator.init(HKDFParameters(it, salt, info)) }
        val out = ByteArray(length)
        generator.generateBytes(out, 0, length)
        return SecretBytes.of(out)
    }

    private companion object {
        const val MAX_LENGTH = 255 * 32
    }
}
