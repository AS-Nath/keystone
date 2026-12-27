package dev.keystone.protocol

import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerializationException
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test

/** Field names and enum spellings must match `docs/api/openapi.yaml`. */
class DtoContractTest {
    private fun <T> check(serializer: KSerializer<T>, json: String) {
        val value = ProtocolJson.decodeFromString(serializer, json)
        val written = ProtocolJson.encodeToString(serializer, value)
        assertEquals(ProtocolJson.parseToJsonElement(json), ProtocolJson.parseToJsonElement(written))
    }

    private val view = """"id":"a","fileId":"b","ownerId":"c","delegateId":"d","delegateDeviceId":"e",
        "state":"suspended","shareTtlSeconds":300,"useCount":1,"createdAt":"t","expiresAt":"t","useLimit":2,
        "pairingExpiresAt":"t","endedAt":"t""""
    private val event = """"id":"a","delegationId":"b","type":"FILL","occurredAt":"t""""
    private val keys = """"signPub":"s","agreePub":"g","fingerprint":"f""""

    @Test
    fun `account and device messages`() {
        check(RegisterAccountRequest.serializer(), """{"email":"e","password":"p"}""")
        check(LoginRequest.serializer(), """{"email":"e","password":"p"}""")
        check(BootstrapSession.serializer(), """{"accountId":"a","accessToken":"t","expiresInSeconds":600}""")
        check(RegisterDeviceRequest.serializer(), """{"signPub":"s","agreePub":"g","replacesDeviceId":"d"}""")
        val device = """{"deviceId":"d","accountId":"a",$keys,"registeredAt":"t","revokedAt":"t"}"""
        check(DeviceView.serializer(), device)
        check(DeviceList.serializer(), """{"items":[$device]}""")
        check(LookupResponse.serializer(), """{"accountId":"a","deviceId":"d",$keys}""")
        for (purpose in listOf("auth", "unlock", "op")) {
            check(ChallengeRequest.serializer(), """{"purpose":"$purpose","deviceId":"d","delegationId":"x"}""")
        }
        check(ChallengeResponse.serializer(), """{"challenge":"c","expiresInSeconds":60}""")
        check(TokenRequest.serializer(), """{"deviceId":"d","challenge":"c","signature":"s"}""")
        check(TokenResponse.serializer(), """{"accessToken":"t","expiresInSeconds":900}""")
    }

    @Test
    fun `delegation and unlock messages`() {
        check(
            CreateDelegationRequest.serializer(),
            """{"fileId":"f","delegateId":"d","delegateDeviceId":"e","shareTtlSeconds":300,
                "authorityShare":"s","pairingCode":"c","expiresAt":"t","useLimit":1}""",
        )
        check(DelegationView.serializer(), "{$view}")
        check(DelegationDetail.serializer(), """{$view,"ownerSignPub":"k"}""")
        check(DelegationPage.serializer(), """{"items":[{$view}],"nextCursor":"n"}""")
        for (state in listOf("pending", "active", "expired", "revoked")) {
            check(DelegationView.serializer(), "{${view.replace("suspended", state)}}")
        }
        check(RedeemRequest.serializer(), """{"code":"c"}""")
        check(RevokeAllResponse.serializer(), """{"revokedCount":3}""")
        check(UnlockRequest.serializer(), """{"delegationId":"d","challenge":"c","signature":"s"}""")
        check(
            UnlockResponse.serializer(),
            """{"ephemeralPub":"e","nonce":"n","ciphertext":"c","ttlSeconds":300,"serverTime":"t"}""",
        )
    }

    @Test
    fun `audit, error and health messages`() {
        check(AuditEventDto.serializer(), """{$event,"deviceId":"d"}""")
        check(AuditBatchRequest.serializer(), """{"events":[{$event}]}""")
        check(AuditBatchResponse.serializer(), """{"accepted":1}""")
        check(AuditPage.serializer(), """{"items":[{$event}],"nextCursor":"n"}""")
        for (type in AuditEventType.entries) {
            check(AuditEventDto.serializer(), "{${event.replace("FILL", type.name)}}")
        }
        check(ErrorResponse.serializer(), """{"code":"${ErrorCodes.DENIED}","message":"m","requestId":"r"}""")
        check(HealthResponse.serializer(), """{"status":"ok"}""")
    }

    @Test
    fun `unknown keys are ignored and missing keys are errors`() {
        val extra = ProtocolJson.decodeFromString(RedeemRequest.serializer(), """{"code":"c","later":1}""")
        assertEquals("c", extra.code)
        assertThrows(SerializationException::class.java) {
            ProtocolJson.decodeFromString(TokenRequest.serializer(), """{"deviceId":"d"}""")
        }
    }

    @Test
    fun `secrets do not appear in toString`() {
        assertFalse(LoginRequest("e", "hunter2hunter2").toString().contains("hunter2"))
        assertFalse(TokenResponse("token-value", 1).toString().contains("token-value"))
    }
}
