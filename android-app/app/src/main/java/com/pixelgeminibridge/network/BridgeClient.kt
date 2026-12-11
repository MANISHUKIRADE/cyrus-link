package com.pixelgeminibridge.network

import com.pixelgeminibridge.crypto.BridgeCrypto
import com.pixelgeminibridge.crypto.ClientHandshake
import com.pixelgeminibridge.crypto.DeviceIdentity
import com.pixelgeminibridge.crypto.E2EESession
import com.pixelgeminibridge.crypto.PairingHelper
import com.pixelgeminibridge.security.PairedLaptop
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.withTimeout
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.json.JSONObject
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager

enum class TransportMode { LOCAL_WIFI, INTERNET_RELAY }

/**
 * Dual-path E2EE WebSocket client for Pixel 11.
 * Supports direct local Wi-Fi (sub-10ms latency) and zero-knowledge Internet Relay.
 */
class BridgeClient(
    private val identity: DeviceIdentity,
    private val onStatusChange: (connected: Boolean, label: String) -> Unit,
    private val onProactiveAlert: (JSONObject) -> Unit = {}
) {
    private val httpPublic = OkHttpClient.Builder()
        .pingInterval(20, TimeUnit.SECONDS)
        .connectTimeout(10, TimeUnit.SECONDS)
        .readTimeout(0, TimeUnit.MILLISECONDS)
        .build()

    // Local LAN client verifies the pinned SHA-256 fingerprint of the laptop's self-signed TLS cert
    // (when present in the pairing QR); inner payloads are also authenticated by PGB-E2EE-v1 Ed25519+X25519+AES-GCM.
    private fun buildLocalClient(pinnedSha256: String): OkHttpClient {
        val expected = pinnedSha256.trim().lowercase()
        val tm = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
                if (expected.isNotEmpty()) {
                    if (chain.isEmpty()) throw CertificateException("Empty server certificate chain")
                    val digest = MessageDigest.getInstance("SHA-256").digest(chain[0].encoded)
                    val actual = digest.joinToString("") { "%02x".format(it) }
                    if (actual != expected) {
                        throw CertificateException("TLS cert pin mismatch: expected $expected, got $actual")
                    }
                }
            }
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
        }
        val ssl = SSLContext.getInstance("TLS").apply { init(null, arrayOf(tm), SecureRandom()) }
        return OkHttpClient.Builder()
            .sslSocketFactory(ssl.socketFactory, tm)
            .hostnameVerifier { _, _ -> true }
            .pingInterval(20, TimeUnit.SECONDS)
            .connectTimeout(8, TimeUnit.SECONDS)
            .readTimeout(0, TimeUnit.MILLISECONDS)
            .build()
    }

    private val localClients = ConcurrentHashMap<String, OkHttpClient>()

    private fun clientFor(isRelay: Boolean, pinnedSha256: String = ""): OkHttpClient {
        if (isRelay) return httpPublic
        val key = pinnedSha256.trim().lowercase()
        return localClients.computeIfAbsent(key) { buildLocalClient(key) }
    }

    private var ws: WebSocket? = null
    private var session: E2EESession? = null
    private var activeLaptop: PairedLaptop? = null
    private var activeMode: TransportMode = TransportMode.LOCAL_WIFI
    private val pending = ConcurrentHashMap<String, CompletableDeferred<JSONObject>>()
    private val reqCounter = AtomicInteger(1)

    suspend fun pairWithJson(rawJson: String): PairedLaptop {
        val info = JSONObject(rawJson.trim())
        val laptopId = info.getString("laptop_id")
        val laptopPubB64 = info.getString("laptop_ed25519_pub")
        val token = info.getString("token")
        val localUrl = info.optString("local_url")
        val relayUrl = info.optString("relay_url", "")
        val tlsCertSha256 = info.optString("tls_cert_sha256", "")
        val targetUrl = localUrl.ifBlank { relayUrl }
        require(targetUrl.isNotBlank()) { "Pairing JSON missing local_url and relay_url" }

        val ackDeferred = CompletableDeferred<JSONObject>()
        val isRelayPairing = localUrl.isBlank() && relayUrl.isNotBlank()
        val pairWs = clientFor(isRelayPairing, tlsCertSha256).newWebSocket(
            Request.Builder().url(targetUrl).build(),
            object : WebSocketListener() {
                override fun onOpen(webSocket: WebSocket, response: Response) {
                    val req = PairingHelper.buildPairRequest(identity, laptopId, token)
                    webSocket.send(req.toString())
                }

                override fun onMessage(webSocket: WebSocket, text: String) {
                    ackDeferred.complete(JSONObject(text))
                    webSocket.close(1000, "Paired")
                }

                override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                    ackDeferred.completeExceptionally(t)
                }
            }
        )

        val ack = try {
            withTimeout(15_000) { ackDeferred.await() }
        } catch (e: Exception) {
            pairWs.cancel()
            throw e
        }
        if (ack.optString("type") == "error") {
            throw SecurityException(ack.optString("error", "Pairing rejected"))
        }
        val sas = PairingHelper.verifyPairAck(
            identity,
            BridgeCrypto.b64uDecode(laptopPubB64),
            token,
            ack
        )
        return PairedLaptop(
            laptopId = laptopId,
            laptopName = ack.optString("laptop_name", info.optString("laptop_name", "Linux Laptop")),
            laptopEd25519PubB64 = laptopPubB64,
            localUrl = localUrl,
            relayUrl = relayUrl,
            sas = sas,
            tlsCertSha256 = tlsCertSha256
        )
    }

    fun connect(laptop: PairedLaptop, mode: TransportMode) {
        disconnect()
        activeLaptop = laptop
        activeMode = mode

        val url = when (mode) {
            TransportMode.LOCAL_WIFI -> laptop.localUrl.ifBlank { laptop.relayUrl }
            TransportMode.INTERNET_RELAY -> laptop.relayUrl.ifBlank { laptop.localUrl }
        }
        if (url.isBlank()) {
            onStatusChange(false, "No endpoint configured")
            return
        }

        val usingRelay = mode == TransportMode.INTERNET_RELAY && laptop.relayUrl.isNotBlank()
        onStatusChange(false, "Connecting (${if (usingRelay) "Relay" else "Wi-Fi"})...")

        var handshake: ClientHandshake? = null
        var relayRegistered = !usingRelay

        ws = clientFor(usingRelay, laptop.tlsCertSha256).newWebSocket(
            Request.Builder().url(url).build(),
            object : WebSocketListener() {
                override fun onOpen(webSocket: WebSocket, response: Response) {
                    try {
                        if (usingRelay) {
                            webSocket.send(PairingHelper.buildRelayRegister(identity).toString())
                        } else {
                            handshake = ClientHandshake(
                                identity,
                                laptop.laptopId,
                                BridgeCrypto.b64uDecode(laptop.laptopEd25519PubB64)
                            )
                            webSocket.send(handshake!!.buildClientHello().toString())
                        }
                    } catch (e: Exception) {
                        onStatusChange(false, "Handshake error: ${e.message}")
                        webSocket.close(1002, "Handshake failed")
                    }
                }

                override fun onMessage(webSocket: WebSocket, text: String) {
                    try {
                        var msg = JSONObject(text)
                        if (usingRelay) {
                            if (!relayRegistered) {
                                if (!msg.optBoolean("ok", false)) {
                                    throw SecurityException(msg.optString("error", "Relay register failed"))
                                }
                                relayRegistered = true
                                handshake = ClientHandshake(
                                    identity,
                                    laptop.laptopId,
                                    BridgeCrypto.b64uDecode(laptop.laptopEd25519PubB64)
                                )
                                sendEnvelope(webSocket, laptop.laptopId, true, handshake!!.buildClientHello())
                                return
                            }
                            if (msg.optString("relay") == "error") {
                                onStatusChange(false, "Laptop offline on relay")
                                return
                            }
                            if (msg.optString("relay") != "forward") return
                            msg = msg.getJSONObject("payload")
                        }

                        when (msg.optString("type")) {
                            "server_hello" -> {
                                val hs = handshake ?: throw SecurityException("Unexpected server_hello")
                                session = hs.finish(msg)
                                handshake = null
                                val tag = if (usingRelay) "Relay" else "Wi-Fi"
                                onStatusChange(true, "E2EE ($tag) • ${laptop.laptopName} • SAS ${laptop.sas}")
                            }
                            "enc" -> {
                                val s = session ?: throw SecurityException("No active E2EE session")
                                val plain = s.decryptJson(msg)
                                if (plain.optString("type") == "proactive_alert") {
                                    plain.optJSONObject("alert")?.let { onProactiveAlert(it) }
                                } else {
                                    val id = plain.optString("id")
                                    pending.remove(id)?.complete(plain)
                                }
                            }
                            "error" -> {
                                onStatusChange(false, "Security error: ${msg.optString("error")}")
                            }
                        }
                    } catch (e: Exception) {
                        onStatusChange(false, "Crypto error: ${e.message}")
                        webSocket.close(4003, "Crypto failure")
                    }
                }

                override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                    session = null
                    // Automatic failover: if local Wi-Fi fails and relay exists, switch to relay!
                    if (mode == TransportMode.LOCAL_WIFI && laptop.relayUrl.isNotBlank()) {
                        connect(laptop, TransportMode.INTERNET_RELAY)
                    } else {
                        onStatusChange(false, "Disconnected: ${t.message ?: "network error"}")
                    }
                }

                override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                    session = null
                    onStatusChange(false, "Disconnected")
                }
            }
        )
    }

    private fun sendEnvelope(
        socket: WebSocket,
        laptopId: String,
        usingRelay: Boolean,
        payload: JSONObject
    ) {
        if (usingRelay) {
            val env = JSONObject()
                .put("relay", "forward")
                .put("to", laptopId)
                .put("from", identity.deviceId)
                .put("payload", payload)
            socket.send(env.toString())
        } else {
            socket.send(payload.toString())
        }
    }

    /** Fire-and-forget encrypted event for high-frequency touchpad moves/scrolls (zero reply overhead). */
    fun sendEvent(cmd: String, args: JSONObject = JSONObject()): Boolean {
        val s = session ?: return false
        val socket = ws ?: return false
        val laptop = activeLaptop ?: return false
        val id = "e${reqCounter.getAndIncrement()}"
        val frame = s.encryptJson(
            JSONObject()
                .put("id", id)
                .put("cmd", cmd)
                .put("args", args)
                .put("no_reply", true)
        )
        val usingRelay = activeMode == TransportMode.INTERNET_RELAY && laptop.relayUrl.isNotBlank()
        sendEnvelope(socket, laptop.laptopId, usingRelay, frame)
        return true
    }

    suspend fun sendCommand(cmd: String, args: JSONObject = JSONObject()): JSONObject {
        val s = session ?: throw IllegalStateException("Not connected (no E2EE session)")
        val socket = ws ?: throw IllegalStateException("WebSocket closed")
        val laptop = activeLaptop ?: throw IllegalStateException("Not paired")
        val id = "a${reqCounter.getAndIncrement()}"
        val frame = s.encryptJson(
            JSONObject()
                .put("id", id)
                .put("cmd", cmd)
                .put("args", args)
        )
        val deferred = CompletableDeferred<JSONObject>()
        pending[id] = deferred
        val usingRelay = activeMode == TransportMode.INTERNET_RELAY && laptop.relayUrl.isNotBlank()
        sendEnvelope(socket, laptop.laptopId, usingRelay, frame)
        return try {
            withTimeout(30_000) { deferred.await() }
        } finally {
            pending.remove(id)
        }
    }

    fun disconnect() {
        ws?.close(1000, "Client disconnect")
        ws = null
        session = null
        pending.values.forEach { it.cancel() }
        pending.clear()
    }
}
