package dev.keystone.crypto

import java.security.SecureRandom

/** The two halves of a file key (SEC-006). */
public object KeySplitter {
    public const val SHARE_BYTES: Int = 32
    public const val FILE_ID_BYTES: Int = 16

    /** Returns (file share, authority share). The caller closes both. */
    public fun newShares(rng: SecureRandom): Pair<SecretBytes, SecretBytes> =
        SecretBytes.random(SHARE_BYTES, rng) to SecretBytes.random(SHARE_BYTES, rng)

    public fun deriveFileKey(
        fileId: ByteArray,
        fileShare: SecretBytes,
        authorityShare: SecretBytes,
        hkdf: Hkdf,
    ): SecretBytes {
        require(fileId.size == FILE_ID_BYTES) { "fileId must be $FILE_ID_BYTES bytes" }
        require(fileShare.size == SHARE_BYTES && authorityShare.size == SHARE_BYTES) {
            "shares must be $SHARE_BYTES bytes"
        }
        val joined = fileShare.withBytes { first -> authorityShare.withBytes { second -> first + second } }
        return SecretBytes.of(joined).use { hkdf.derive(it, fileId, Ctx.FILE_KEY) }
    }
}
