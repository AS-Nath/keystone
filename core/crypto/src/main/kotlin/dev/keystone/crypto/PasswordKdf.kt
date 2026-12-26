package dev.keystone.crypto

import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import java.nio.ByteBuffer
import java.nio.CharBuffer

/** The floor stops downgrades. The ceiling stops an edited header from exhausting the device. */
public data class Argon2idParams(val memoryKiB: Int, val iterations: Int, val parallelism: Int) {
    init {
        require(memoryKiB in MIN_MEMORY_KIB..MAX_MEMORY_KIB) { "memoryKiB out of range" }
        require(iterations in MIN_ITERATIONS..MAX_ITERATIONS) { "iterations out of range" }
        require(parallelism in 1..MAX_PARALLELISM) { "parallelism out of range" }
    }

    public companion object {
        public const val MIN_MEMORY_KIB: Int = 32 * 1024
        public const val MAX_MEMORY_KIB: Int = 512 * 1024
        public const val MIN_ITERATIONS: Int = 2
        public const val MAX_ITERATIONS: Int = 64
        public const val MAX_PARALLELISM: Int = 4
        public val DEFAULT: Argon2idParams = Argon2idParams(64 * 1024, 3, 1)
    }
}

public interface PasswordKdf {
    public fun derive(password: CharArray, salt: ByteArray, params: Argon2idParams, outLen: Int = 32): SecretBytes

    public fun calibrate(targetMillis: Long = 500, start: Argon2idParams = Argon2idParams.DEFAULT): Argon2idParams
}

public class Argon2idKdf : PasswordKdf {
    override fun derive(password: CharArray, salt: ByteArray, params: Argon2idParams, outLen: Int): SecretBytes {
        require(salt.size >= MIN_SALT_BYTES) { "salt too short" }
        require(outLen >= MIN_OUT_BYTES) { "output too short" }
        val encoded = encodeUtf8(password)
        try {
            return SecretBytes.of(
                argon2id(encoded, salt, params.memoryKiB, params.iterations, params.parallelism, outLen),
            )
        } finally {
            encoded.fill(0)
        }
    }

    override fun calibrate(targetMillis: Long, start: Argon2idParams): Argon2idParams {
        val salt = ByteArray(MIN_SALT_BYTES)
        return calibrateIterations(targetMillis, start) { params ->
            val begin = System.nanoTime()
            derive("calibration".toCharArray(), salt, params).close()
            (System.nanoTime() - begin) / 1_000_000
        }
    }

    private fun encodeUtf8(chars: CharArray): ByteArray {
        val buffer: ByteBuffer = Charsets.UTF_8.encode(CharBuffer.wrap(chars))
        val out = ByteArray(buffer.remaining())
        buffer.get(out)
        if (buffer.hasArray()) buffer.array().fill(0)
        return out
    }

    private companion object {
        const val MIN_SALT_BYTES = 16
        const val MIN_OUT_BYTES = 16
    }
}

/** NFR-001 upper limit on a single derivation. */
private const val MAX_MILLIS = 1_500L

internal fun calibrateIterations(
    targetMillis: Long,
    start: Argon2idParams,
    measureMillis: (Argon2idParams) -> Long,
): Argon2idParams {
    var current = start
    var elapsed = measureMillis(current)
    if (elapsed > MAX_MILLIS) return start.copy(iterations = Argon2idParams.MIN_ITERATIONS)
    while (elapsed < targetMillis && current.iterations < Argon2idParams.MAX_ITERATIONS) {
        val scaled = current.iterations * targetMillis / elapsed.coerceAtLeast(1)
        val next = current.copy(
            iterations = scaled.toInt().coerceIn(current.iterations + 1, Argon2idParams.MAX_ITERATIONS),
        )
        val nextElapsed = measureMillis(next)
        if (nextElapsed > MAX_MILLIS) break
        current = next
        elapsed = nextElapsed
    }
    return current
}

/**
 * Raw Argon2id (version 0x13) with no floor, so the RFC 9106 vector can be tested.
 * Production code goes through [Argon2idKdf].
 */
internal fun argon2id(
    password: ByteArray,
    salt: ByteArray,
    memoryKiB: Int,
    iterations: Int,
    parallelism: Int,
    outLen: Int,
    secret: ByteArray? = null,
    associated: ByteArray? = null,
): ByteArray {
    val builder = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
        .withVersion(Argon2Parameters.ARGON2_VERSION_13)
        .withMemoryAsKB(memoryKiB)
        .withIterations(iterations)
        .withParallelism(parallelism)
        .withSalt(salt)
    secret?.let { builder.withSecret(it) }
    associated?.let { builder.withAdditional(it) }
    val generator = Argon2BytesGenerator()
    generator.init(builder.build())
    val out = ByteArray(outLen)
    generator.generateBytes(password, out)
    return out
}
