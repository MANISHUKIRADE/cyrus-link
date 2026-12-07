package com.pixelgeminibridge.crypto

import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * PGB-E2EE-v1 cryptographic engine for Pixel 11 (Android API 33+).
 *
 * Byte-for-byte interoperable with:
 * - laptop-daemon/laptop_daemon/crypto.py (Python)
 * - web-pwa/crypto.js (WebCrypto)
 */
object BridgeCrypto {
    const val PROTOCOL_VERSION = 1

    // Standard RFC 8410 ASN.1 X.509 SPKI 12-byte prefixes for raw 32-byte keys
    private val ED25519_SPKI_PREFIX = byteArrayOf(
        0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00
    )
    private val X25519_SPKI_PREFIX = byteArrayOf(
        0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x6E, 0x03, 0x21, 0x00
    )

    private val secureRandom = SecureRandom()

    fun b64uEncode(bytes: ByteArray): String =
        Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    fun b64uDecode(str: String): ByteArray =
        Base64.getUrlDecoder().decode(str)

    fun sha256(data: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").digest(data)

    fun toHex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it) }

    fun concat(vararg parts: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        for (p in parts) out.write(p)
        return out.toByteArray()
    }

    fun deriveDeviceId(ed25519PubRaw: ByteArray): String {
        require(ed25519PubRaw.size == 32) { "Ed25519 public key must be 32 raw bytes" }
        return toHex(sha256(ed25519PubRaw).copyOfRange(0, 16))
    }

    fun computeSas(laptopPubRaw: ByteArray, clientPubRaw: ByteArray): String {
        val digest = sha256(concat("PGB-SAS-V1|".toByteArray(), laptopPubRaw, clientPubRaw))
        val uint32 = ByteBuffer.wrap(digest, 0, 4).order(ByteOrder.BIG_ENDIAN).int.toLong() and 0xFFFFFFFFL
        val code = (uint32 % 1_000_000L).toInt()
        return "%03d-%03d".format(code / 1000, code % 1000)
    }

    fun extractRaw32FromSpki(spki: ByteArray): ByteArray {
        require(spki.size >= 32) { "Invalid SPKI key" }
        return spki.copyOfRange(spki.size - 32, spki.size)
    }

    fun importEd25519PublicKey(raw32: ByteArray): PublicKey {
        require(raw32.size == 32) { "Ed25519 raw public key must be 32 bytes" }
        val spki = concat(ED25519_SPKI_PREFIX, raw32)
        return KeyFactory.getInstance("Ed25519").generatePublic(X509EncodedKeySpec(spki))
    }

    fun importX25519PublicKey(raw32: ByteArray): PublicKey {
        require(raw32.size == 32) { "X25519 raw public key must be 32 bytes" }
        val spki = concat(X25519_SPKI_PREFIX, raw32)
        return KeyFactory.getInstance("X25519").generatePublic(X509EncodedKeySpec(spki))
    }

    fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(salt, "HmacSHA256"))
        val prk = mac.doFinal(ikm)

        val out = ByteArrayOutputStream()
        var prev = ByteArray(0)
        var counter = 1
        while (out.size() < length) {
            mac.init(SecretKeySpec(prk, "HmacSHA256"))
            mac.update(prev)
            mac.update(info)
            mac.update(counter.toByte())
            prev = mac.doFinal()
            out.write(prev)
            counter++
        }
        return out.toByteArray().copyOfRange(0, length)
    }

    fun computeTranscriptHash(
        clientId: String,
        laptopId: String,
        cEphPub: ByteArray,
        cNonce: ByteArray,
        sEphPub: ByteArray,
        sNonce: ByteArray
    ): ByteArray {
        val transcript = concat(
            "PGB-HS-V1|$clientId|$laptopId|".toByteArray(),
            cEphPub,
            cNonce,
            sEphPub,
            sNonce
        )
        return sha256(transcript)
    }

    fun randomBytes(size: Int): ByteArray = ByteArray(size).also { secureRandom.nextBytes(it) }
}

data class DeviceIdentity(
    val name: String,
    val privateKey: PrivateKey,
    val publicBytes: ByteArray
) {
    val deviceId: String = BridgeCrypto.deriveDeviceId(publicBytes)
    val publicB64: String = BridgeCrypto.b64uEncode(publicBytes)
    val privatePkcs8B64: String = BridgeCrypto.b64uEncode(privateKey.encoded)

    fun sign(message: ByteArray): ByteArray {
        val sig = Signature.getInstance("Ed25519")
        sig.initSign(privateKey)
        sig.update(message)
        return sig.sign()
    }

    companion object {
        fun generate(name: String = "Pixel 11"): DeviceIdentity {
            val kpg = KeyPairGenerator.getInstance("Ed25519")
            val kp: KeyPair = kpg.generateKeyPair()
            val rawPub = BridgeCrypto.extractRaw32FromSpki(kp.public.encoded)
            return DeviceIdentity(name, kp.private, rawPub)
        }

        fun fromEncoded(name: String, pkcs8B64: String, pubB64: String): DeviceIdentity {
            val priv = KeyFactory.getInstance("Ed25519")
                .generatePrivate(PKCS8EncodedKeySpec(BridgeCrypto.b64uDecode(pkcs8B64)))
            val pubRaw = BridgeCrypto.b64uDecode(pubB64)
            return DeviceIdentity(name, priv, pubRaw)
        }

        fun verify(pubRaw: ByteArray, signature: ByteArray, message: ByteArray) {
            val sig = Signature.getInstance("Ed25519")
            sig.initVerify(BridgeCrypto.importEd25519PublicKey(pubRaw))
            sig.update(message)
            if (!sig.verify(signature)) {
                throw SecurityException("Invalid Ed25519 signature")
            }
        }
    }
}

class E2EESession(
    val sessionId: String,
    private val c2sKey: ByteArray,
    private val s2cKey: ByteArray,
    private val c2sPrefix: ByteArray,
    private val s2cPrefix: ByteArray
) {
    private var sendSeq: Long = 0
    private var recvSeq: Long = 0

    private fun buildNonce(prefix: ByteArray, seq: Long): ByteArray {
        val buf = ByteBuffer.allocate(12).order(ByteOrder.BIG_ENDIAN)
        buf.put(prefix)
        buf.putLong(seq)
        return buf.array()
    }

    private fun buildAad(dir: String, seq: Long): ByteArray =
        "PGB-FRAME-V1|$sessionId|$dir|$seq".toByteArray()

    @Synchronized
    fun encryptJson(payload: JSONObject): JSONObject {
        sendSeq += 1
        val seq = sendSeq
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.ENCRYPT_MODE,
            SecretKeySpec(c2sKey, "AES"),
            GCMParameterSpec(128, buildNonce(c2sPrefix, seq))
        )
        cipher.updateAAD(buildAad("c2s", seq))
        val ct = cipher.doFinal(payload.toString().toByteArray(Charsets.UTF_8))
        return JSONObject()
            .put("type", "enc")
            .put("sid", sessionId)
            .put("dir", "c2s")
            .put("seq", seq)
            .put("ct", BridgeCrypto.b64uEncode(ct))
    }

    @Synchronized
    fun decryptJson(frame: JSONObject): JSONObject {
        if (frame.optString("type") != "enc") throw SecurityException("Expected encrypted frame")
        if (frame.optString("sid") != sessionId) throw SecurityException("Session ID mismatch")
        if (frame.optString("dir") != "s2c") throw SecurityException("Direction mismatch")
        val seq = frame.optLong("seq", -1L)
        if (seq <= recvSeq) throw SecurityException("Replay or out-of-order frame seq=$seq")

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            Cipher.DECRYPT_MODE,
            SecretKeySpec(s2cKey, "AES"),
            GCMParameterSpec(128, buildNonce(s2cPrefix, seq))
        )
        cipher.updateAAD(buildAad("s2c", seq))
        val pt = cipher.doFinal(BridgeCrypto.b64uDecode(frame.getString("ct")))
        recvSeq = seq
        return JSONObject(String(pt, Charsets.UTF_8))
    }
}

class ClientHandshake(
    private val identity: DeviceIdentity,
    private val laptopId: String,
    private val laptopPubRaw: ByteArray
) {
    private lateinit var cEphKp: KeyPair
    private lateinit var cEphPubRaw: ByteArray
    private lateinit var cNonce: ByteArray

    fun buildClientHello(): JSONObject {
        val kpg = KeyPairGenerator.getInstance("X25519")
        cEphKp = kpg.generateKeyPair()
        cEphPubRaw = BridgeCrypto.extractRaw32FromSpki(cEphKp.public.encoded)
        cNonce = BridgeCrypto.randomBytes(16)

        val signed = BridgeCrypto.concat(
            "PGB-HS-C1|${identity.deviceId}|$laptopId|".toByteArray(),
            cEphPubRaw,
            cNonce
        )
        val sig = identity.sign(signed)
        return JSONObject()
            .put("type", "client_hello")
            .put("v", BridgeCrypto.PROTOCOL_VERSION)
            .put("client_id", identity.deviceId)
            .put("c_eph_pub", BridgeCrypto.b64uEncode(cEphPubRaw))
            .put("c_nonce", BridgeCrypto.b64uEncode(cNonce))
            .put("sig", BridgeCrypto.b64uEncode(sig))
    }

    fun finish(serverHello: JSONObject): E2EESession {
        if (serverHello.optString("type") != "server_hello" ||
            serverHello.optInt("v") != BridgeCrypto.PROTOCOL_VERSION
        ) {
            throw SecurityException("Invalid server_hello")
        }
        if (serverHello.optString("laptop_id") != laptopId) {
            throw SecurityException("laptop_id mismatch")
        }
        val sEphPubRaw = BridgeCrypto.b64uDecode(serverHello.getString("s_eph_pub"))
        val sNonce = BridgeCrypto.b64uDecode(serverHello.getString("s_nonce"))
        val sig = BridgeCrypto.b64uDecode(serverHello.getString("sig"))

        val transcriptHash = BridgeCrypto.computeTranscriptHash(
            identity.deviceId,
            laptopId,
            cEphPubRaw,
            cNonce,
            sEphPubRaw,
            sNonce
        )
        DeviceIdentity.verify(
            laptopPubRaw,
            sig,
            BridgeCrypto.concat("PGB-HS-S1|".toByteArray(), transcriptHash)
        )

        val ka = KeyAgreement.getInstance("X25519")
        ka.init(cEphKp.private)
        ka.doPhase(BridgeCrypto.importX25519PublicKey(sEphPubRaw), true)
        val sharedSecret = ka.generateSecret()

        val okm = BridgeCrypto.hkdfSha256(
            ikm = sharedSecret,
            salt = transcriptHash,
            info = "PGB-E2EE-V1-KEYS".toByteArray(),
            length = 80
        )
        return E2EESession(
            sessionId = BridgeCrypto.toHex(okm.copyOfRange(72, 80)),
            c2sKey = okm.copyOfRange(0, 32),
            s2cKey = okm.copyOfRange(32, 64),
            c2sPrefix = okm.copyOfRange(64, 68),
            s2cPrefix = okm.copyOfRange(68, 72)
        )
    }
}

object PairingHelper {
    fun buildPairRequest(
        identity: DeviceIdentity,
        laptopId: String,
        token: String,
        ts: Long = System.currentTimeMillis() / 1000L
    ): JSONObject {
        val msg = BridgeCrypto.concat(
            "PGB-PAIR-V1|$laptopId|$token|".toByteArray(),
            identity.publicBytes,
            "|$ts".toByteArray()
        )
        return JSONObject()
            .put("type", "pair_request")
            .put("v", BridgeCrypto.PROTOCOL_VERSION)
            .put("client_id", identity.deviceId)
            .put("client_name", identity.name)
            .put("client_ed25519_pub", identity.publicB64)
            .put("token", token)
            .put("ts", ts)
            .put("sig", BridgeCrypto.b64uEncode(identity.sign(msg)))
    }

    fun verifyPairAck(
        identity: DeviceIdentity,
        laptopPubRaw: ByteArray,
        token: String,
        ack: JSONObject
    ): String {
        val msg = BridgeCrypto.concat(
            "PGB-PAIR-ACK-V1|${identity.deviceId}|$token|".toByteArray(),
            laptopPubRaw
        )
        DeviceIdentity.verify(laptopPubRaw, BridgeCrypto.b64uDecode(ack.getString("sig")), msg)
        val expectedSas = BridgeCrypto.computeSas(laptopPubRaw, identity.publicBytes)
        if (ack.optString("sas") != expectedSas) {
            throw SecurityException("SAS mismatch")
        }
        return expectedSas
    }

    fun buildRelayRegister(
        identity: DeviceIdentity,
        ts: Long = System.currentTimeMillis() / 1000L
    ): JSONObject {
        val msg = "PGB-RELAY-REG-V1|${identity.deviceId}|$ts".toByteArray()
        return JSONObject()
            .put("relay", "register")
            .put("device_id", identity.deviceId)
            .put("ed25519_pub", identity.publicB64)
            .put("ts", ts)
            .put("sig", BridgeCrypto.b64uEncode(identity.sign(msg)))
    }
}
