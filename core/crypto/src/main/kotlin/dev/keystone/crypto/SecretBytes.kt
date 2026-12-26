package dev.keystone.crypto

import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Owns a byte array that is zeroed on [close]. Zeroing is best-effort on the JVM.
 *
 * Read the contents with [withBytes]. Use Kotlin's standard `use { }` to close the instance.
 * Not thread-safe.
 */
public class SecretBytes private constructor(private val bytes: ByteArray) : AutoCloseable {
    private var closed = false

    public val size: Int get() = bytes.size

    /** Gives access to the underlying array. Do not keep a reference to it after [block] returns. */
    public fun <R> withBytes(block: (ByteArray) -> R): R {
        check(!closed) { "SecretBytes is closed" }
        return block(bytes)
    }

    /** An independent copy, which the caller must close. */
    public fun copy(): SecretBytes = withBytes { SecretBytes(it.copyOf()) }

    override fun close() {
        bytes.fill(0)
        closed = true
    }

    override fun toString(): String = "SecretBytes(***)"

    public companion object {
        /** Takes ownership of [bytes]: the caller must not use the array again. */
        public fun of(bytes: ByteArray): SecretBytes = SecretBytes(bytes)

        public fun random(size: Int, rng: SecureRandom): SecretBytes = SecretBytes(randomBytes(size, rng))
    }
}

/** Compares contents in constant time (for equal lengths). */
public fun SecretBytes.constantTimeEquals(other: SecretBytes): Boolean =
    withBytes { mine -> other.withBytes { theirs -> MessageDigest.isEqual(mine, theirs) } }

/** The single place randomness is drawn from. There is no fallback generator. */
internal fun randomBytes(size: Int, rng: SecureRandom): ByteArray {
    val out = ByteArray(size)
    try {
        rng.nextBytes(out)
    } catch (e: RuntimeException) {
        throw CryptoError.RngFailure(e)
    }
    return out
}
