package com.pixelgeminibridge.ui

import android.app.Application
import android.net.Uri
import android.util.Base64
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.pixelgeminibridge.network.BridgeClient
import com.pixelgeminibridge.network.MdnsDiscovery
import com.pixelgeminibridge.network.TransportMode
import com.pixelgeminibridge.security.PairedLaptop
import com.pixelgeminibridge.security.SecureVault
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.io.ByteArrayOutputStream

data class ChatMessage(
    val isUser: Boolean,
    val text: String,
    val tools: List<String> = emptyList(),
    val provider: String = "",
    val tier: String = ""
)

data class FileEntry(
    val name: String,
    val path: String,
    val isDir: Boolean,
    val size: Long
)

data class ProactiveAlertItem(
    val id: String,
    val severity: String,
    val title: String,
    val message: String,
    val suggestedPrompt: String
)

data class BridgeUiState(
    val connected: Boolean = false,
    val statusLabel: String = "Not paired",
    val mode: TransportMode = TransportMode.LOCAL_WIFI,
    val aiProvider: String = "auto",
    val orbState: String = "idle", // idle | listening | thinking | speaking
    val mood: String = "Calm",
    val pairedLaptop: PairedLaptop? = null,
    val alerts: List<ProactiveAlertItem> = emptyList(),
    val chat: List<ChatMessage> = emptyList(),
    val batteryText: String = "--",
    val cpuRamText: String = "--",
    val volume: Float = 50f,
    val brightness: Float = 70f,
    val nowPlaying: String = "--",
    val terminalOutput: String = "E2EE Guarded Terminal ready.\n",
    val clipboardText: String = "",
    val cwd: String = "",
    val files: List<FileEntry> = emptyList(),
    val pairStatus: String = "",
    val screenshotBytes: ByteArray? = null,
    val screenshotStatus: String = "",
    val transferStatus: String = ""
)

class BridgeViewModel(app: Application) : AndroidViewModel(app) {
    private val vault = SecureVault(app.applicationContext)
    private val identity = vault.loadOrCreateIdentity()

    private val _ui = MutableStateFlow(BridgeUiState())
    val ui: StateFlow<BridgeUiState> = _ui.asStateFlow()

    private val client = BridgeClient(
        identity = identity,
        onStatusChange = { connected, label ->
            _ui.update { it.copy(connected = connected, statusLabel = label) }
            if (connected) {
                refreshStatus()
                listFiles("")
                fetchAlerts()
                fetchPastEpisodes()
            }
        },
        onProactiveAlert = { alertJson -> pushAlert(alertJson) }
    )

    private fun pushAlert(obj: JSONObject) {
        val item = ProactiveAlertItem(
            id = obj.optString("id"),
            severity = obj.optString("severity", "info"),
            title = obj.optString("title"),
            message = obj.optString("message"),
            suggestedPrompt = obj.optString("suggested_prompt", "")
        )
        _ui.update { st ->
            if (st.alerts.any { it.id == item.id }) st
            else st.copy(alerts = listOf(item) + st.alerts.take(9))
        }
    }

    fun fetchAlerts() = runCmd("proactive.alerts") { resp ->
        val arr = resp.optJSONArray("alerts") ?: return@runCmd
        for (i in 0 until arr.length()) pushAlert(arr.getJSONObject(i))
    }

    fun dismissAlert(id: String) {
        _ui.update { st -> st.copy(alerts = st.alerts.filterNot { it.id == id }) }
        runCmd("proactive.dismiss", JSONObject().put("alert_id", id))
    }

    fun fetchPastEpisodes() = runCmd("memory.episodes") { resp ->
        val arr = resp.optJSONArray("episodes") ?: return@runCmd
        if (_ui.value.chat.isNotEmpty()) return@runCmd
        val restored = mutableListOf<ChatMessage>()
        val start = maxOf(0, arr.length() - 6)
        for (i in start until arr.length()) {
            val ep = arr.getJSONObject(i)
            val u = ep.optString("user_text").trim()
            val r = ep.optString("reply_text").trim()
            if (u.isNotEmpty()) restored.add(ChatMessage(isUser = true, text = u))
            if (r.isNotEmpty()) restored.add(ChatMessage(isUser = false, text = r, provider = ep.optString("channel", "")))
        }
        if (restored.isNotEmpty()) {
            _ui.update { it.copy(chat = restored) }
        }
    }

    fun clearChat() {
        _ui.update { it.copy(chat = emptyList(), orbState = "idle", mood = "Calm") }
    }

    fun setOrbListening(listening: Boolean) {
        _ui.update { it.copy(orbState = if (listening) "listening" else "idle") }
    }

    private val mdns = MdnsDiscovery(app.applicationContext) { found ->
        val current = _ui.value.pairedLaptop ?: return@MdnsDiscovery
        if (found.deviceId == current.laptopId) {
            val scheme = if (current.localUrl.startsWith("wss://")) "wss" else "ws"
            val refreshedUrl = "$scheme://${found.host}:${found.port}/ws"
            if (refreshedUrl != current.localUrl) {
                val updated = current.copy(localUrl = refreshedUrl)
                vault.savePairedLaptop(updated)
                _ui.update { it.copy(pairedLaptop = updated) }
                if (!_ui.value.connected && _ui.value.mode == TransportMode.LOCAL_WIFI) {
                    client.connect(updated, TransportMode.LOCAL_WIFI)
                }
            }
        }
    }

    init {
        mdns.start()
        val saved = vault.loadPairedLaptop()
        if (saved != null) {
            _ui.update { it.copy(pairedLaptop = saved) }
            client.connect(saved, TransportMode.LOCAL_WIFI)
        }
    }

    fun toggleMode() {
        val laptop = _ui.value.pairedLaptop ?: return
        val next = if (_ui.value.mode == TransportMode.LOCAL_WIFI) {
            TransportMode.INTERNET_RELAY
        } else {
            TransportMode.LOCAL_WIFI
        }
        _ui.update { it.copy(mode = next) }
        client.connect(laptop, next)
    }

    fun pairWithJson(rawJson: String, onSuccess: () -> Unit) {
        viewModelScope.launch(Dispatchers.IO) {
            _ui.update { it.copy(pairStatus = "Verifying Ed25519 pairing...") }
            try {
                val laptop = client.pairWithJson(rawJson)
                vault.savePairedLaptop(laptop)
                _ui.update { it.copy(pairedLaptop = laptop, pairStatus = "Paired! SAS ${laptop.sas}") }
                client.connect(laptop, TransportMode.LOCAL_WIFI)
                onSuccess()
            } catch (e: Exception) {
                _ui.update { it.copy(pairStatus = "Pairing failed: ${e.message}") }
            }
        }
    }

    fun setAiProvider(provider: String) {
        _ui.update { it.copy(aiProvider = provider) }
    }

    fun sendGeminiPrompt(prompt: String) {
        val clean = prompt.trim()
        if (clean.isEmpty()) return
        val provider = _ui.value.aiProvider
        _ui.update { it.copy(chat = it.chat + ChatMessage(isUser = true, text = clean), orbState = "thinking", mood = "Focused") }
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val resp = client.sendCommand(
                    "gemini.ask",
                    JSONObject().put("prompt", clean).put("provider", provider)
                )
                val tools = mutableListOf<String>()
                val arr = resp.optJSONArray("tool_actions")
                if (arr != null) {
                    for (i in 0 until arr.length()) {
                        val obj = arr.getJSONObject(i)
                        val ok = obj.optJSONObject("result")?.optBoolean("ok", false) == true
                        tools.add("${obj.optString("tool").replace("_", " ")} ${if (ok) "✓" else "✕"}")
                    }
                }
                val reply = resp.optString("reply", resp.optString("error", "Done"))
                val usedProvider = resp.optString("provider", "")
                val usedTier = resp.optString("tier", "")
                val moodRaw = resp.optString("mood", "warm").replaceFirstChar { it.uppercase() }
                _ui.update {
                    it.copy(
                        chat = it.chat + ChatMessage(false, reply, tools, usedProvider, usedTier),
                        orbState = "idle",
                        mood = moodRaw
                    )
                }
            } catch (e: Exception) {
                _ui.update {
                    it.copy(
                        chat = it.chat + ChatMessage(false, "Error: ${e.message}"),
                        orbState = "idle",
                        mood = "Alert"
                    )
                }
            }
        }
    }

    fun refreshStatus() = runCmd("system.status") { resp ->
        val st = resp.optJSONObject("status") ?: return@runCmd
        val batt = st.optJSONObject("battery")
        val battStr = if (batt != null) {
            "${batt.optDouble("percent")}%${if (batt.optBoolean("plugged")) " ⚡" else ""}"
        } else "AC Power"
        val cpu = st.optDouble("cpu_percent", Double.NaN)
        val ram = st.optDouble("memory_percent", Double.NaN)
        val vol = st.optJSONObject("volume")?.optInt("percent", 50)?.toFloat() ?: 50f
        val bright = st.optInt("brightness", 70).toFloat()
        val media = st.optJSONObject("media")
        val title = media?.optString("title").orEmpty()
        val mStatus = media?.optString("status").orEmpty()
        _ui.update {
            it.copy(
                batteryText = battStr,
                cpuRamText = "${if (cpu.isNaN()) "--" else "${cpu.toInt()}%"} / ${if (ram.isNaN()) "--" else "${ram.toInt()}%"}",
                volume = vol,
                brightness = bright,
                nowPlaying = if (title.isNotBlank()) "$mStatus: $title" else mStatus.ifBlank { "--" }
            )
        }
    }

    fun setVolume(pct: Int) {
        _ui.update { it.copy(volume = pct.toFloat()) }
        runCmd("system.volume", JSONObject().put("percent", pct))
    }

    fun setBrightness(pct: Int) {
        _ui.update { it.copy(brightness = pct.toFloat()) }
        runCmd("system.brightness", JSONObject().put("percent", pct))
    }

    fun toggleMute() = runCmd("system.mute")
    fun mediaControl(action: String) = runCmd("media.control", JSONObject().put("action", action)) { refreshStatus() }
    fun lockScreen() = runCmd("system.lock")
    fun suspendLaptop() = runCmd("system.suspend")
    fun notifyLaptop(title: String, body: String) =
        runCmd("system.notify", JSONObject().put("title", title).put("body", body))

    fun mouseMove(dx: Int, dy: Int) {
        client.sendEvent("input.mouse_move", JSONObject().put("dx", dx).put("dy", dy))
    }
    fun mouseClick(button: String) = runCmd("input.mouse_click", JSONObject().put("button", button))
    fun mouseScroll(dy: Int) {
        client.sendEvent("input.mouse_scroll", JSONObject().put("dy", dy))
    }
    fun typeText(text: String) = runCmd("input.type_text", JSONObject().put("text", text))

    fun captureScreenshot() {
        _ui.update { it.copy(screenshotStatus = "Capturing E2EE snapshot...") }
        runCmd("screen.snapshot") { resp ->
            if (!resp.optBoolean("ok", false)) {
                _ui.update { it.copy(screenshotStatus = resp.optString("error", "Capture failed")) }
                return@runCmd
            }
            val raw = Base64.decode(resp.getString("data_b64"), Base64.DEFAULT)
            _ui.update {
                it.copy(
                    screenshotBytes = raw,
                    screenshotStatus = "Captured (${raw.size / 1024} KB, E2EE)"
                )
            }
        }
    }

    fun downloadFileToUri(remotePath: String, destUri: Uri) {
        viewModelScope.launch(Dispatchers.IO) {
            _ui.update { it.copy(transferStatus = "Downloading $remotePath...") }
            try {
                val out = getApplication<Application>().contentResolver.openOutputStream(destUri)
                    ?: throw IllegalStateException("Cannot open destination file")
                out.use { stream ->
                    var offset = 0
                    while (true) {
                        val res = client.sendCommand(
                            "files.read_chunk",
                            JSONObject().put("path", remotePath).put("offset", offset).put("length", 262_144)
                        )
                        if (!res.optBoolean("ok", false)) {
                            throw IllegalStateException(res.optString("error", "Read failed"))
                        }
                        val chunk = Base64.decode(res.getString("data_b64"), Base64.DEFAULT)
                        stream.write(chunk)
                        offset += chunk.size
                        if (res.optBoolean("eof", true)) break
                    }
                }
                _ui.update { it.copy(transferStatus = "Downloaded $remotePath (E2EE)") }
            } catch (e: Exception) {
                _ui.update { it.copy(transferStatus = "Download failed: ${e.message}") }
            }
        }
    }

    fun uploadFileFromUri(srcUri: Uri, fileName: String) {
        viewModelScope.launch(Dispatchers.IO) {
            val remotePath = if (_ui.value.cwd.isBlank()) fileName else "${_ui.value.cwd}/$fileName"
            _ui.update { it.copy(transferStatus = "Uploading $fileName...") }
            try {
                val inp = getApplication<Application>().contentResolver.openInputStream(srcUri)
                    ?: throw IllegalStateException("Cannot read selected file")
                val buf = ByteArray(262_144)
                var offset = 0
                inp.use { stream ->
                    while (true) {
                        val read = stream.read(buf)
                        if (read <= 0) break
                        val slice = if (read == buf.size) buf else buf.copyOf(read)
                        val b64 = Base64.encodeToString(slice, Base64.NO_WRAP)
                        val res = client.sendCommand(
                            "files.write_chunk",
                            JSONObject()
                                .put("path", remotePath)
                                .put("data_b64", b64)
                                .put("offset", offset)
                                .put("truncate", offset == 0)
                        )
                        if (!res.optBoolean("ok", false)) {
                            throw IllegalStateException(res.optString("error", "Upload failed"))
                        }
                        offset += read
                    }
                }
                _ui.update { it.copy(transferStatus = "Uploaded $remotePath ($offset bytes, E2EE)") }
                listFiles(_ui.value.cwd)
            } catch (e: Exception) {
                _ui.update { it.copy(transferStatus = "Upload failed: ${e.message}") }
            }
        }
    }

    fun runTerminal(command: String) {
        val clean = command.trim()
        if (clean.isEmpty()) return
        _ui.update { it.copy(terminalOutput = it.terminalOutput + "\n$ $clean\n") }
        runCmd("terminal.exec", JSONObject().put("command", clean)) { resp ->
            val out = resp.optString("stdout") + resp.optString("stderr") +
                resp.optString("error").let { if (it.isNotBlank()) "[ERR] $it\n" else "" }
            _ui.update { it.copy(terminalOutput = it.terminalOutput + out) }
        }
    }

    fun pullClipboard() = runCmd("clipboard.get") { resp ->
        _ui.update { it.copy(clipboardText = resp.optString("text")) }
    }

    fun pushClipboard(text: String) {
        _ui.update { it.copy(clipboardText = text) }
        runCmd("clipboard.set", JSONObject().put("text", text))
    }

    fun listFiles(path: String) = runCmd("files.list", JSONObject().put("path", path)) { resp ->
        if (!resp.optBoolean("ok", false)) return@runCmd
        val arr = resp.optJSONArray("entries") ?: return@runCmd
        val items = buildList {
            for (i in 0 until arr.length()) {
                val e = arr.getJSONObject(i)
                add(
                    FileEntry(
                        name = e.getString("name"),
                        path = e.getString("path"),
                        isDir = e.getBoolean("is_dir"),
                        size = e.optLong("size", 0L)
                    )
                )
            }
        }
        _ui.update { it.copy(cwd = resp.optString("cwd", ""), files = items) }
    }

    private fun runCmd(
        cmd: String,
        args: JSONObject = JSONObject(),
        onResult: ((JSONObject) -> Unit)? = null
    ) {
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val res = client.sendCommand(cmd, args)
                onResult?.invoke(res)
            } catch (_: Exception) {
            }
        }
    }

    override fun onCleared() {
        mdns.stop()
        client.disconnect()
    }
}
