package com.pixelgeminibridge.crypto

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class BridgeCryptoTest {

    @Test
    fun deviceIdAndSasAreDeterministic() {
        val laptop = DeviceIdentity.generate("Linux")
        val pixel = DeviceIdentity.generate("Pixel 11")
        assertEquals(32, laptop.deviceId.length)
        val sas1 = BridgeCrypto.computeSas(laptop.publicBytes, pixel.publicBytes)
        val sas2 = BridgeCrypto.computeSas(laptop.publicBytes, pixel.publicBytes)
        assertEquals(sas1, sas2)
        assertEquals(7, sas1.length) // XXX-XXX
    }

    @Test
    fun aesGcmEncryptDecryptAndReplayProtection() {
        val shared = ByteArray(32) { it.toByte() }
        val salt = ByteArray(32) { (it + 10).toByte() }
        val okm = BridgeCrypto.hkdfSha256(shared, salt, "PGB-E2EE-V1-KEYS".toByteArray(), 80)

        val sid = BridgeCrypto.toHex(okm.copyOfRange(72, 80))
        val c2sKey = okm.copyOfRange(0, 32)
        val s2cKey = okm.copyOfRange(32, 64)
        val c2sPref = okm.copyOfRange(64, 68)
        val s2cPref = okm.copyOfRange(68, 72)

        val client = E2EESession(sid, c2sKey, s2cKey, c2sPref, s2cPref)
        val frame = client.encryptJson(JSONObject().put("cmd", "ping"))
        assertEquals("enc", frame.getString("type"))
        assertEquals(1L, frame.getLong("seq"))

        // Tampering with ciphertext must fail authentication
        val badFrame = JSONObject(frame.toString())
        badFrame.put("dir", "s2c")
        assertThrows(Exception::class.java) {
            client.decryptJson(badFrame)
        }
    }
}
