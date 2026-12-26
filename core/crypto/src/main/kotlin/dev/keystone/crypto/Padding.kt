package dev.keystone.crypto

import java.nio.ByteBuffer

/** Length-hiding padding: `u32(len) ‖ data ‖ zeros`, rounded up to a multiple of [BLOCK]. */
public object Padding {
    public const val BLOCK: Int = 256
    private const val HEADER = 4

    public fun pad(data: ByteArray): ByteArray {
        require(data.size <= Int.MAX_VALUE - HEADER - BLOCK) { "data too large to pad" }
        val total = (data.size + HEADER + BLOCK - 1) / BLOCK * BLOCK
        val out = ByteArray(total)
        ByteBuffer.wrap(out).putInt(data.size).put(data)
        return out
    }

    /** Returns null if [padded] is not well formed. */
    public fun unpad(padded: ByteArray): ByteArray? {
        if (padded.isEmpty() || padded.size % BLOCK != 0) return null
        val length = ByteBuffer.wrap(padded).getInt()
        // A declared length of 2^31 or more reads as negative here.
        if (length < 0 || length > padded.size - HEADER) return null
        var nonZero = 0
        for (i in HEADER + length until padded.size) nonZero = nonZero or padded[i].toInt()
        if (nonZero != 0) return null
        return padded.copyOfRange(HEADER, HEADER + length)
    }
}
