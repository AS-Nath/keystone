package dev.keystone.crypto

import java.security.SecureRandom

/** Links a test to requirement IDs (test plan, traceability). */
@Target(AnnotationTarget.CLASS, AnnotationTarget.FUNCTION)
annotation class Verifies(vararg val ids: String)

fun hex(value: String): ByteArray = value.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

fun secret(value: String): SecretBytes = SecretBytes.of(hex(value))

class FailingRandom : SecureRandom() {
    override fun nextBytes(bytes: ByteArray) = throw IllegalStateException("no entropy")
}

class FixedRandom(private val value: ByteArray) : SecureRandom() {
    override fun nextBytes(bytes: ByteArray) {
        value.copyInto(bytes)
    }
}
