package dev.keystone.crypto

import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.security.SecureRandom

/** TC-CRY-15 */
@Verifies("FR-010", "SEC-002")
class VaultCryptoTest {
    private val vaults = VaultCrypto(Argon2idKdf(), AesGcm(), SecureRandom())
    private val floor = Argon2idParams(32 * 1024, 2, 1)
    private val password = "correct horse".toCharArray()

    @Test
    fun `unlocks only with the right password`() {
        val (header, key) = vaults.createVault(password, floor)
        assertTrue(key.constantTimeEquals(vaults.unlockWithPassword(header, password)!!))
        assertNull(vaults.unlockWithPassword(header, "wrong".toCharArray()))
    }

    @Test
    fun `changing the password or parameters keeps the vault key`() {
        val (header, key) = vaults.createVault(password, floor)
        val biometric = SealedBox(ByteArray(12), ByteArray(48))
        val withBiometric =
            VaultHeader(header.vaultId, header.kdfSalt, header.kdfParams, header.vkWrappedByPassword, biometric)
        val new = "battery staple".toCharArray()

        val changed = vaults.changePassword(withBiometric, password, new)!!
        assertNull(vaults.unlockWithPassword(changed, password))
        assertTrue(key.constantTimeEquals(vaults.unlockWithPassword(changed, new)!!))
        assertNotNull(changed.vkWrappedByBiometric)

        val stronger = vaults.rewrapParams(changed, new, floor.copy(iterations = 3))!!
        assertTrue(key.constantTimeEquals(vaults.unlockWithPassword(stronger, new)!!))

        assertNull(vaults.changePassword(header, new, password))
        assertNull(vaults.rewrapParams(header, new, floor))
    }

    @Test
    fun `tampered headers do not unlock`() {
        val (header, _) = vaults.createVault(password, floor.copy(iterations = 3))
        val box = header.vkWrappedByPassword
        val tampered = listOf(
            VaultHeader(header.vaultId, header.kdfSalt, floor, box, null),
            VaultHeader(ByteArray(16), header.kdfSalt, header.kdfParams, box, null),
            VaultHeader(header.vaultId, ByteArray(16), header.kdfParams, box, null),
        )
        for (bad in tampered) assertNull(vaults.unlockWithPassword(bad, password))
    }
}
