package dev.keystone.crypto

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Test

class CtxTest {
    private val infos =
        listOf(Ctx.FILE_KEY, Ctx.RECORD, Ctx.WRAP, Ctx.UNLOCK, Ctx.OP, Ctx.AUTH, Ctx.FILE_SIG).map { String(it) }
    private val tags =
        listOf(Ctx.AAD_FILE, Ctx.AAD_VAULT, Ctx.AAD_WRAP, Ctx.AAD_SHARE, Ctx.AAD_VKWRAP, Ctx.AAD_RELEASE)

    @Test
    fun `all constants are distinct`() {
        val all = infos + tags
        assertEquals(all.size, all.toSet().size)
    }

    @Test
    fun `no AAD tag is a prefix of another`() {
        for (a in tags) for (b in tags) if (a != b) assertFalse(b.startsWith(a))
    }

    @Test
    fun `constants cannot be mutated`() {
        Ctx.WRAP[0] = 0
        assertEquals("keystone/v1/wrap", String(Ctx.WRAP))
    }
}
