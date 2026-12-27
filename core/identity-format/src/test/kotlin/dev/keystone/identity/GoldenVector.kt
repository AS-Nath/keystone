package dev.keystone.identity

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.File

/** Fixed keys for `docs/test-vectors/reference.identity`. Test use only. */
@Serializable
class GoldenVector(
    val delegatePrivateScalar: String,
    val delegatePublicKey: String,
    val ownerPublicKey: String,
    val authorityShare: String,
    val fileSha256: String,
    val payloads: List<String>,
)

val vectorDirectory: File get() = File(System.getProperty("keystone.vectors"))

fun loadVector(): GoldenVector =
    Json.decodeFromString(GoldenVector.serializer(), File(vectorDirectory, "reference.json").readText())
