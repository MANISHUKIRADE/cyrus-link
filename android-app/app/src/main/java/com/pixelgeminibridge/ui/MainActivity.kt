package com.pixelgeminibridge.ui

import android.app.Activity
import android.content.Intent
import android.graphics.BitmapFactory
import android.os.Bundle
import android.provider.OpenableColumns
import android.speech.RecognizerIntent
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.ui.input.pointer.positionChange
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.viewmodel.compose.viewModel
import com.pixelgeminibridge.network.TransportMode
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.roundToInt
import kotlin.math.sin

// Midnight Signal color palette (matching web app & floating HUD)
private val MidnightBg = Color(0xFF06040D)
private val MidnightCard = Color(0xFF120E22)
private val MidnightCardAlt = Color(0xFF1A1430)
private val MidnightHairline = Color(0x18FFFFFF)
private val MidnightText = Color(0xFFF4F1FF)
private val MidnightMuted = Color(0xFFA9A2C2)
private val Violet = Color(0xFF8B5CF6)
private val Magenta = Color(0xFFD946EF)
private val Cyan = Color(0xFF22D3EE)
private val Mint = Color(0xFF34D399)
private val Amber = Color(0xFFFBBF24)
private val Rose = Color(0xFFFB7185)

private val CyrusDarkScheme = darkColorScheme(
    primary = Violet,
    onPrimary = Color.White,
    secondary = Magenta,
    onSecondary = Color.White,
    tertiary = Cyan,
    background = MidnightBg,
    onBackground = MidnightText,
    surface = MidnightCard,
    onSurface = MidnightText,
    surfaceVariant = MidnightCardAlt,
    onSurfaceVariant = MidnightMuted,
    error = Rose,
)

class MainActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            var unlocked by remember { mutableStateOf(false) }

            LaunchedEffect(Unit) {
                authenticateBiometric(
                    onSuccess = { unlocked = true },
                    onFallback = { unlocked = true }
                )
            }

            MaterialTheme(colorScheme = CyrusDarkScheme) {
                if (unlocked) {
                    CyrusMobileApp()
                } else {
                    Box(
                        Modifier
                            .fillMaxSize()
                            .background(MidnightBg),
                        contentAlignment = Alignment.Center
                    ) {
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            CyrusOrb(state = "idle", size = 120.dp)
                            Spacer(Modifier.height(18.dp))
                            Text("Unlock Cyrus Link", fontSize = 22.sp, fontWeight = FontWeight.SemiBold, color = MidnightText)
                            Spacer(Modifier.height(6.dp))
                            Text("End-to-end encrypted laptop companion", fontSize = 13.sp, color = MidnightMuted)
                            Spacer(Modifier.height(20.dp))
                            Button(
                                onClick = { authenticateBiometric({ unlocked = true }, { unlocked = true }) },
                                shape = RoundedCornerShape(999.dp),
                                colors = ButtonDefaults.buttonColors(containerColor = Violet)
                            ) { Text("Authenticate") }
                        }
                    }
                }
            }
        }
    }

    private fun authenticateBiometric(onSuccess: () -> Unit, onFallback: () -> Unit) {
        val mgr = BiometricManager.from(this)
        val authenticators = BiometricManager.Authenticators.BIOMETRIC_STRONG or
            BiometricManager.Authenticators.DEVICE_CREDENTIAL
        if (mgr.canAuthenticate(authenticators) != BiometricManager.BIOMETRIC_SUCCESS) {
            onFallback()
            return
        }
        val prompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) = onSuccess()
            }
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Cyrus Link")
            .setSubtitle("Verify identity for E2EE laptop control")
            .setAllowedAuthenticators(authenticators)
            .build()
        prompt.authenticate(info)
    }
}

@Composable
fun CyrusOrb(
    state: String,
    size: Dp,
    modifier: Modifier = Modifier,
    onClick: (() -> Unit)? = null
) {
    val inf = rememberInfiniteTransition(label = "orb")
    val phase by inf.animateFloat(
        initialValue = 0f,
        targetValue = (2.0 * PI).toFloat(),
        animationSpec = infiniteRepeatable(
            animation = tween(
                durationMillis = when (state) {
                    "thinking" -> 2200
                    "listening" -> 3200
                    "speaking" -> 2800
                    else -> 5600
                },
                easing = LinearEasing
            ),
            repeatMode = RepeatMode.Restart
        ),
        label = "phase"
    )
    val c1 = when (state) {
        "listening" -> Cyan
        "thinking" -> Magenta
        "speaking" -> Mint
        else -> Violet
    }
    val c2 = when (state) {
        "listening" -> Violet
        "thinking" -> Cyan
        "speaking" -> Violet
        else -> Magenta
    }

    Box(
        modifier = modifier
            .size(size)
            .clip(CircleShape)
            .let { if (onClick != null) it.clickable(onClick = onClick) else it },
        contentAlignment = Alignment.Center
    ) {
        Canvas(Modifier.fillMaxSize()) {
            val cx = this.size.width / 2f
            val cy = this.size.height / 2f
            val r = this.size.minDimension * 0.38f

            // Volumetric ambient glow halo
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(c1.copy(alpha = 0.45f), c2.copy(alpha = 0.18f), Color.Transparent),
                    center = Offset(cx, cy),
                    radius = r * 1.45f
                ),
                radius = r * 1.45f,
                center = Offset(cx, cy)
            )

            // 10 flowing silk-plasma filament rings
            val energy = if (state == "idle") 1.0f else 1.55f
            for (i in 0 until 10) {
                val path = Path()
                val ringR = r * (0.62f + (i % 5) * 0.085f)
                val p = phase * (1f + (i % 3) * 0.35f) + i * 0.72f
                val steps = 64
                for (s in 0..steps) {
                    val a = (s.toFloat() / steps) * (2.0 * PI).toFloat()
                    val wave = sin(a * 3f + p) * (r * 0.085f * energy) +
                        cos(a * 5f - p * 1.2f + i) * (r * 0.045f * energy)
                    val rr = ringR + wave
                    val x = cx + cos(a + i * 0.2f) * rr
                    val y = cy + sin(a + i * 0.2f) * rr * (0.88f + 0.12f * sin(p))
                    if (s == 0) path.moveTo(x, y) else path.lineTo(x, y)
                }
                path.close()
                drawPath(
                    path = path,
                    color = (if (i % 2 == 0) c1 else c2).copy(alpha = if (i % 3 == 0) 0.65f else 0.30f),
                    style = Stroke(width = if (i % 3 == 0) 3.2f else 1.8f, cap = StrokeCap.Round)
                )
            }

            // Glass rim highlight
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(Color.White.copy(alpha = 0.22f), Color.Transparent, c1.copy(alpha = 0.38f)),
                    center = Offset(cx - r * 0.25f, cy - r * 0.28f),
                    radius = r * 1.05f
                ),
                radius = r,
                center = Offset(cx, cy)
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CyrusMobileApp(vm: BridgeViewModel = viewModel()) {
    val state by vm.ui.collectAsState()
    var selectedTab by remember { mutableIntStateOf(0) }
    var showPairDialog by remember { mutableStateOf(false) }

    Box(
        Modifier
            .fillMaxSize()
            .background(
                Brush.verticalGradient(
                    listOf(Color(0xFF120B26), MidnightBg, Color(0xFF0A0618))
                )
            )
    ) {
        Scaffold(
            containerColor = Color.Transparent,
            topBar = {
                Row(
                    Modifier
                        .fillMaxWidth()
                        .statusBarsPadding()
                        .padding(horizontal = 16.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        CyrusOrb(state = state.orbState, size = 34.dp)
                        Column {
                            Text("Cyrus", fontWeight = FontWeight.SemiBold, fontSize = 18.sp, color = MidnightText)
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                Box(
                                    Modifier
                                        .size(7.dp)
                                        .clip(CircleShape)
                                        .background(if (state.connected) Mint else Amber)
                                )
                                Text(
                                    state.statusLabel,
                                    fontSize = 12.sp,
                                    color = MidnightMuted,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis
                                )
                            }
                        }
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Surface(
                            shape = RoundedCornerShape(999.dp),
                            color = MidnightCardAlt,
                            modifier = Modifier.clickable { vm.toggleMode() }
                        ) {
                            Text(
                                if (state.mode == TransportMode.LOCAL_WIFI) "Wi-Fi" else "Relay",
                                modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                                fontSize = 12.sp,
                                color = MidnightText
                            )
                        }
                        Surface(
                            shape = RoundedCornerShape(999.dp),
                            color = Violet,
                            modifier = Modifier.clickable { showPairDialog = true }
                        ) {
                            Text(
                                "Pair",
                                modifier = Modifier.padding(horizontal = 14.dp, vertical = 6.dp),
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = Color.White
                            )
                        }
                    }
                }
            },
            bottomBar = {
                FloatingPillDock(selectedTab = selectedTab, onSelect = { selectedTab = it })
            }
        ) { pad ->
            Box(Modifier.padding(pad).fillMaxSize()) {
                when (selectedTab) {
                    0 -> CyrusAssistantTab(state, vm)
                    1 -> ControlTab(state, vm)
                    2 -> InputTab(vm)
                    3 -> TerminalTab(state, vm)
                    4 -> FilesTab(state, vm)
                }
            }
        }
    }

    if (showPairDialog) {
        PairLaptopDialog(
            status = state.pairStatus,
            onDismiss = { showPairDialog = false },
            onPair = { json -> vm.pairWithJson(json) { showPairDialog = false } }
        )
    }
}

@Composable
private fun FloatingPillDock(selectedTab: Int, onSelect: (Int) -> Unit) {
    val items: List<Pair<String, ImageVector>> = listOf(
        "Cyrus" to Icons.Default.AutoAwesome,
        "Controls" to Icons.Default.Tune,
        "Pad" to Icons.Default.TouchApp,
        "Shell" to Icons.Default.Terminal,
        "Files" to Icons.Default.Folder,
    )
    Box(
        Modifier
            .fillMaxWidth()
            .navigationBarsPadding()
            .padding(bottom = 14.dp),
        contentAlignment = Alignment.Center
    ) {
        Row(
            Modifier
                .clip(RoundedCornerShape(999.dp))
                .background(Color(0xD8150F26))
                .border(1.dp, MidnightHairline, RoundedCornerShape(999.dp))
                .padding(6.dp),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            items.forEachIndexed { idx, (label, icon) ->
                val active = selectedTab == idx
                Box(
                    Modifier
                        .size(48.dp)
                        .clip(CircleShape)
                        .background(
                            if (active) Brush.linearGradient(listOf(Violet, Magenta))
                            else Brush.linearGradient(listOf(Color.Transparent, Color.Transparent))
                        )
                        .clickable { onSelect(idx) },
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        icon,
                        contentDescription = label,
                        tint = if (active) Color.White else MidnightMuted,
                        modifier = Modifier.size(22.dp)
                    )
                }
            }
        }
    }
}

@Composable
private fun CyrusAssistantTab(state: BridgeUiState, vm: BridgeViewModel) {
    var input by remember { mutableStateOf("") }
    val listState = rememberLazyListState()
    val voiceLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { res ->
        vm.setOrbListening(false)
        if (res.resultCode == Activity.RESULT_OK) {
            val spoken = res.data?.getStringArrayListExtra(RecognizerIntent.EXTRA_RESULTS)?.firstOrNull()
            if (!spoken.isNullOrBlank()) vm.sendGeminiPrompt(spoken)
        }
    }
    val startVoice: () -> Unit = {
        vm.setOrbListening(true)
        val intent = Intent(RecognizerIntent.ACTION_RECOGNIZE_SPEECH).apply {
            putExtra(RecognizerIntent.EXTRA_LANGUAGE_MODEL, RecognizerIntent.LANGUAGE_MODEL_FREE_FORM)
            putExtra(RecognizerIntent.EXTRA_PROMPT, "Speak to Cyrus")
        }
        voiceLauncher.launch(intent)
    }

    LaunchedEffect(state.chat.size) {
        if (state.chat.isNotEmpty()) listState.animateScrollToItem(state.chat.lastIndex)
    }

    Column(Modifier.fillMaxSize().padding(horizontal = 16.dp)) {
        // Guardian proactive alerts banner
        if (state.alerts.isNotEmpty()) {
            val alert = state.alerts.first()
            Surface(
                shape = RoundedCornerShape(20.dp),
                color = Color(0x28FBBF24),
                modifier = Modifier.fillMaxWidth().padding(bottom = 10.dp)
            ) {
                Row(
                    Modifier.padding(12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(alert.title, fontWeight = FontWeight.SemiBold, fontSize = 13.sp, color = MidnightText)
                        Text(alert.message, fontSize = 12.sp, color = MidnightMuted, maxLines = 2)
                    }
                    if (alert.suggestedPrompt.isNotBlank()) {
                        Spacer(Modifier.width(8.dp))
                        Surface(
                            shape = RoundedCornerShape(999.dp),
                            color = Violet,
                            modifier = Modifier.clickable {
                                vm.sendGeminiPrompt(alert.suggestedPrompt)
                                vm.dismissAlert(alert.id)
                            }
                        ) {
                            Text("Handle", Modifier.padding(horizontal = 12.dp, vertical = 6.dp), fontSize = 12.sp, color = Color.White)
                        }
                    }
                }
            }
        }

        if (state.chat.isEmpty()) {
            // Midnight Signal Hero Stage
            Column(
                Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center
            ) {
                Text("Personal AI Companion", fontSize = 13.sp, color = MidnightMuted)
                Spacer(Modifier.height(6.dp))
                Text("How can I help", fontSize = 30.sp, fontWeight = FontWeight.SemiBold, color = MidnightText)
                Text("you today?", fontSize = 30.sp, fontWeight = FontWeight.SemiBold, color = Color(0xFFE879F9))
                Spacer(Modifier.height(12.dp))
                CyrusOrb(state = state.orbState, size = 190.dp, onClick = startVoice)
                Spacer(Modifier.height(8.dp))
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Surface(shape = RoundedCornerShape(999.dp), color = MidnightCardAlt) {
                        Text(
                            state.mood.uppercase(),
                            Modifier.padding(horizontal = 10.dp, vertical = 3.dp),
                            fontSize = 10.sp,
                            fontWeight = FontWeight.Bold,
                            color = Color(0xFFC4B5FD)
                        )
                    }
                    Text("Tap the orb to speak", fontSize = 13.sp, color = MidnightMuted)
                }
                Spacer(Modifier.height(18.dp))
                // 2x2 Frosted Bento Quick Actions
                val quick = listOf(
                    "System check" to "Check my CPU, RAM, battery, temperature and volume",
                    "Free up space" to "Analyze what is filling my disk and suggest safe caches to clean",
                    "Play music" to "Play my favorite chill song on Spotify",
                    "Tools & memory" to "Show my Knowledge Graph memories and installed MCP servers"
                )
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    for (row in quick.chunked(2)) {
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                            for ((title, prompt) in row) {
                                Surface(
                                    shape = RoundedCornerShape(20.dp),
                                    color = MidnightCard,
                                    modifier = Modifier
                                        .weight(1f)
                                        .border(1.dp, MidnightHairline, RoundedCornerShape(20.dp))
                                        .clickable { vm.sendGeminiPrompt(prompt) }
                                ) {
                                    Column(Modifier.padding(14.dp)) {
                                        Text(title, fontWeight = FontWeight.SemiBold, fontSize = 14.sp, color = MidnightText)
                                        Spacer(Modifier.height(4.dp))
                                        Text("Tap to run", fontSize = 11.sp, color = MidnightMuted)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else {
            // Compact orb header + conversation thread
            Row(
                Modifier.fillMaxWidth().padding(bottom = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    CyrusOrb(state = state.orbState, size = 44.dp, onClick = startVoice)
                    Column {
                        Text(
                            when (state.orbState) {
                                "thinking" -> "Thinking…"
                                "listening" -> "Listening…"
                                else -> "Ready when you are"
                            },
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 14.sp,
                            color = MidnightText
                        )
                        Text(state.mood, fontSize = 12.sp, color = Color(0xFFC4B5FD))
                    }
                }
                TextButton(onClick = { vm.clearChat() }) {
                    Text("New chat", color = MidnightMuted, fontSize = 12.sp)
                }
            }

            LazyColumn(
                state = listState,
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                items(state.chat) { msg ->
                    Column(
                        Modifier.fillMaxWidth(),
                        horizontalAlignment = if (msg.isUser) Alignment.End else Alignment.Start
                    ) {
                        Box(
                            Modifier
                                .widthIn(max = 310.dp)
                                .clip(
                                    if (msg.isUser) RoundedCornerShape(20.dp, 20.dp, 6.dp, 20.dp)
                                    else RoundedCornerShape(20.dp, 20.dp, 20.dp, 6.dp)
                                )
                                .background(
                                    if (msg.isUser) Brush.linearGradient(listOf(Violet, Magenta))
                                    else Brush.linearGradient(listOf(MidnightCard, MidnightCardAlt))
                                )
                                .padding(horizontal = 14.dp, vertical = 11.dp)
                        ) {
                            Column {
                                Text(msg.text, color = MidnightText, fontSize = 14.sp, lineHeight = 20.sp)
                                if (msg.provider.isNotBlank() || msg.tier.isNotBlank() || msg.tools.isNotEmpty()) {
                                    Spacer(Modifier.height(6.dp))
                                    val meta = buildList {
                                        if (msg.tier.isNotBlank()) add(msg.tier.uppercase())
                                        else if (msg.provider.isNotBlank()) add(msg.provider.uppercase())
                                        addAll(msg.tools)
                                    }.joinToString(" · ")
                                    Text(meta, fontSize = 11.sp, color = Color(0xFFC4B5FD))
                                }
                            }
                        }
                    }
                }
            }
        }

        // Floating glass composer pill
        Spacer(Modifier.height(8.dp))
        Row(
            Modifier
                .fillMaxWidth()
                .padding(bottom = 8.dp)
                .clip(RoundedCornerShape(999.dp))
                .background(MidnightCardAlt)
                .border(1.dp, MidnightHairline, RoundedCornerShape(999.dp))
                .padding(horizontal = 12.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            TextField(
                value = input,
                onValueChange = { input = it },
                modifier = Modifier.weight(1f),
                placeholder = { Text("Ask Cyrus anything…", color = MidnightMuted, fontSize = 14.sp) },
                singleLine = true,
                colors = TextFieldDefaults.colors(
                    focusedContainerColor = Color.Transparent,
                    unfocusedContainerColor = Color.Transparent,
                    focusedIndicatorColor = Color.Transparent,
                    unfocusedIndicatorColor = Color.Transparent,
                    focusedTextColor = MidnightText,
                    unfocusedTextColor = MidnightText
                )
            )
            IconButton(onClick = startVoice) {
                Icon(Icons.Default.Mic, contentDescription = "Voice", tint = if (state.orbState == "listening") Cyan else MidnightText)
            }
            Box(
                Modifier
                    .size(40.dp)
                    .clip(CircleShape)
                    .background(Brush.linearGradient(listOf(Violet, Magenta)))
                    .clickable {
                        if (input.isNotBlank()) {
                            vm.sendGeminiPrompt(input)
                            input = ""
                        }
                    },
                contentAlignment = Alignment.Center
            ) {
                Icon(Icons.Default.ArrowUpward, contentDescription = "Send", tint = Color.White, modifier = Modifier.size(20.dp))
            }
        }
    }
}

@Composable
private fun ControlTab(state: BridgeUiState, vm: BridgeViewModel) {
    Column(
        Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Surface(shape = RoundedCornerShape(24.dp), color = MidnightCard, modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                    Text("This laptop", fontWeight = FontWeight.SemiBold, fontSize = 16.sp, color = MidnightText)
                    TextButton(onClick = { vm.refreshStatus() }) { Text("Refresh", color = Color(0xFFC4B5FD)) }
                }
                Text("Battery: ${state.batteryText}", color = MidnightMuted, fontSize = 14.sp)
                Text("CPU / RAM: ${state.cpuRamText}", color = MidnightMuted, fontSize = 14.sp)
                Text("Now Playing: ${state.nowPlaying}", color = MidnightMuted, fontSize = 14.sp)
            }
        }

        Surface(shape = RoundedCornerShape(24.dp), color = MidnightCard, modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                Text("Volume: ${state.volume.roundToInt()}%", color = MidnightText, fontWeight = FontWeight.Medium)
                Slider(
                    value = state.volume,
                    onValueChange = { vm.setVolume(it.roundToInt()) },
                    valueRange = 0f..150f,
                    colors = SliderDefaults.colors(thumbColor = Color.White, activeTrackColor = Violet)
                )
                Text("Brightness: ${state.brightness.roundToInt()}%", color = MidnightText, fontWeight = FontWeight.Medium)
                Slider(
                    value = state.brightness,
                    onValueChange = { vm.setBrightness(it.roundToInt()) },
                    valueRange = 5f..100f,
                    colors = SliderDefaults.colors(thumbColor = Color.White, activeTrackColor = Magenta)
                )
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceEvenly) {
                    IconButton(onClick = { vm.mediaControl("previous") }) { Icon(Icons.Default.SkipPrevious, "Prev", tint = MidnightText) }
                    FilledIconButton(
                        onClick = { vm.mediaControl("play-pause") },
                        colors = IconButtonDefaults.filledIconButtonColors(containerColor = Violet)
                    ) { Icon(Icons.Default.PlayArrow, "Play/Pause", tint = Color.White) }
                    IconButton(onClick = { vm.mediaControl("next") }) { Icon(Icons.Default.SkipNext, "Next", tint = MidnightText) }
                    IconButton(onClick = { vm.toggleMute() }) { Icon(Icons.Default.VolumeOff, "Mute", tint = MidnightText) }
                }
            }
        }

        Surface(shape = RoundedCornerShape(24.dp), color = MidnightCard, modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Power & Screen Peek", fontWeight = FontWeight.SemiBold, color = MidnightText)
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { vm.notifyLaptop("Cyrus Mobile", "Encrypted ping from Pixel!") }, Modifier.weight(1f)) { Text("Ping") }
                    Button(
                        onClick = { vm.lockScreen() },
                        colors = ButtonDefaults.buttonColors(containerColor = Rose),
                        modifier = Modifier.weight(1f)
                    ) { Text("Lock") }
                    Button(
                        onClick = { vm.suspendLaptop() },
                        colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF9F1239)),
                        modifier = Modifier.weight(1f)
                    ) { Text("Sleep") }
                }
                Button(
                    onClick = { vm.captureScreenshot() },
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(999.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = Violet)
                ) { Text("Capture Encrypted Screen Peek") }
                if (state.screenshotStatus.isNotBlank()) {
                    Text(state.screenshotStatus, fontSize = 12.sp, color = MidnightMuted)
                }
                state.screenshotBytes?.let { bytes ->
                    val bmp = remember(bytes) { BitmapFactory.decodeByteArray(bytes, 0, bytes.size) }
                    if (bmp != null) {
                        Image(
                            bitmap = bmp.asImageBitmap(),
                            contentDescription = "Laptop screen",
                            modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)),
                            contentScale = ContentScale.FillWidth
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun InputTab(vm: BridgeViewModel) {
    var kbdText by remember { mutableStateOf("") }
    Column(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Box(
            Modifier
                .fillMaxWidth()
                .weight(1f)
                .clip(RoundedCornerShape(24.dp))
                .background(MidnightCard)
                .border(1.dp, MidnightHairline, RoundedCornerShape(24.dp))
                .pointerInput(Unit) {
                    awaitEachGesture {
                        val firstDown = awaitFirstDown(requireUnconsumed = false)
                        firstDown.consume()
                        var totalMoved = 0f
                        var maxPointers = 1
                        var scrollAccum = 0f
                        var moveXAccum = 0f
                        var moveYAccum = 0f
                        var lastSendMs = 0L

                        while (true) {
                            val event = awaitPointerEvent()
                            val active = event.changes.filter { it.pressed }
                            if (active.isEmpty()) break
                            if (active.size > maxPointers) maxPointers = active.size

                            if (active.size == 1 && maxPointers == 1) {
                                val change = active[0]
                                val delta = change.positionChange()
                                change.consume()
                                totalMoved += kotlin.math.hypot(delta.x, delta.y)
                                moveXAccum += delta.x * 1.8f
                                moveYAccum += delta.y * 1.8f
                                val now = android.os.SystemClock.uptimeMillis()
                                val dx = moveXAccum.roundToInt()
                                val dy = moveYAccum.roundToInt()
                                if ((dx != 0 || dy != 0) && now - lastSendMs >= 16L) {
                                    vm.mouseMove(dx, dy)
                                    moveXAccum -= dx
                                    moveYAccum -= dy
                                    lastSendMs = now
                                }
                            } else if (active.size >= 2) {
                                val avgDy = active.map { it.positionChange().y }.average().toFloat()
                                active.forEach { it.consume() }
                                totalMoved += kotlin.math.abs(avgDy)
                                scrollAccum += avgDy
                                val step = (scrollAccum / 36f).roundToInt()
                                if (step != 0) {
                                    vm.mouseScroll(step)
                                    scrollAccum -= step * 36f
                                }
                            }
                        }

                        if (totalMoved < 14f) {
                            vm.mouseClick(if (maxPointers >= 2) "right" else "left")
                        }
                    }
                },
            contentAlignment = Alignment.Center
        ) {
            Text("1-finger move/tap · 2-finger scroll/right-click", color = MidnightMuted, fontSize = 13.sp)
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = { vm.mouseClick("left") }, Modifier.weight(1f)) { Text("Left") }
            OutlinedButton(onClick = { vm.mouseClick("middle") }, Modifier.weight(1f)) { Text("Middle") }
            OutlinedButton(onClick = { vm.mouseClick("right") }, Modifier.weight(1f)) { Text("Right") }
        }
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = kbdText,
                onValueChange = { kbdText = it },
                modifier = Modifier.weight(1f),
                placeholder = { Text("Type text onto laptop…") },
                singleLine = true
            )
            Button(onClick = {
                if (kbdText.isNotBlank()) {
                    vm.typeText(kbdText)
                    kbdText = ""
                }
            }) { Text("Type") }
        }
    }
}

@Composable
private fun TerminalTab(state: BridgeUiState, vm: BridgeViewModel) {
    var cmd by remember { mutableStateOf("") }
    Column(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Box(
            Modifier
                .fillMaxWidth()
                .weight(1f)
                .clip(RoundedCornerShape(20.dp))
                .background(Color(0xFF0A0814))
                .border(1.dp, MidnightHairline, RoundedCornerShape(20.dp))
                .verticalScroll(rememberScrollState())
                .padding(14.dp)
        ) {
            Text(state.terminalOutput, fontFamily = FontFamily.Monospace, fontSize = 12.sp, color = Color(0xFFD8D2EE))
        }
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedTextField(
                value = cmd,
                onValueChange = { cmd = it },
                modifier = Modifier.weight(1f),
                placeholder = { Text("e.g. uname -a && uptime") },
                singleLine = true
            )
            Button(onClick = {
                if (cmd.isNotBlank()) {
                    vm.runTerminal(cmd)
                    cmd = ""
                }
            }) { Text("Run") }
        }
    }
}

@Composable
private fun FilesTab(state: BridgeUiState, vm: BridgeViewModel) {
    val ctx = LocalContext.current
    var clip by remember(state.clipboardText) { mutableStateOf(state.clipboardText) }
    var pendingDownload by remember { mutableStateOf<FileEntry?>(null) }

    val uploadLauncher = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri != null) {
            var name = "upload.bin"
            ctx.contentResolver.query(uri, null, null, null, null)?.use { c ->
                val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (c.moveToFirst() && idx >= 0) name = c.getString(idx)
            }
            vm.uploadFileFromUri(uri, name)
        }
    }
    val downloadLauncher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("*/*")) { uri ->
        val item = pendingDownload
        pendingDownload = null
        if (uri != null && item != null) vm.downloadFileToUri(item.path, uri)
    }

    Column(Modifier.fillMaxSize().padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Surface(shape = RoundedCornerShape(20.dp), color = MidnightCard, modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("E2EE Clipboard", fontWeight = FontWeight.SemiBold, color = MidnightText)
                OutlinedTextField(value = clip, onValueChange = { clip = it }, modifier = Modifier.fillMaxWidth(), maxLines = 3)
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { vm.pullClipboard() }, Modifier.weight(1f)) { Text("Pull") }
                    Button(onClick = { vm.pushClipboard(clip) }, Modifier.weight(1f)) { Text("Push") }
                }
            }
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
            Text("Files (${if (state.cwd.isBlank()) "~" else "~/${state.cwd}"})", fontWeight = FontWeight.SemiBold, color = MidnightText)
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                TextButton(onClick = { vm.listFiles(state.cwd.substringBeforeLast('/', "")) }) { Text("Up") }
                TextButton(onClick = { uploadLauncher.launch("*/*") }) { Text("Upload") }
                TextButton(onClick = { vm.listFiles(state.cwd) }) { Text("Refresh") }
            }
        }
        if (state.transferStatus.isNotBlank()) Text(state.transferStatus, fontSize = 12.sp, color = MidnightMuted)
        LazyColumn(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            items(state.files) { item ->
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = MidnightCard,
                    modifier = Modifier.fillMaxWidth().clickable {
                        if (item.isDir) vm.listFiles(item.path)
                        else {
                            pendingDownload = item
                            downloadLauncher.launch(item.name)
                        }
                    }
                ) {
                    Row(Modifier.padding(12.dp), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text(item.name, color = MidnightText, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f))
                        Text(if (item.isDir) "Open" else "${item.size / 1024} KB", color = MidnightMuted, fontSize = 12.sp)
                    }
                }
            }
        }
    }
}

@Composable
private fun PairLaptopDialog(status: String, onDismiss: () -> Unit, onPair: (String) -> Unit) {
    var jsonText by remember { mutableStateOf("") }
    var showQrScanner by remember { mutableStateOf(false) }

    if (showQrScanner) {
        QrScannerDialog(
            onQrScanned = { raw ->
                showQrScanner = false
                jsonText = raw
                onPair(raw)
            },
            onDismiss = { showQrScanner = false }
        )
        return
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = MidnightCard,
        title = { Text("Pair with Laptop (E2EE)", color = MidnightText) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("Run `gemini-laptop pair --tls` on your laptop and scan the QR code or paste the JSON:", fontSize = 13.sp, color = MidnightMuted)
                Button(
                    onClick = { showQrScanner = true },
                    modifier = Modifier.fillMaxWidth(),
                    colors = ButtonDefaults.buttonColors(containerColor = Violet)
                ) {
                    Icon(Icons.Default.QrCodeScanner, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text("Scan QR with Camera")
                }
                OutlinedTextField(
                    value = jsonText,
                    onValueChange = { jsonText = it },
                    modifier = Modifier.fillMaxWidth().height(110.dp),
                    placeholder = { Text("{\"v\":1,\"laptop_id\":\"...\",\"token\":\"...\"}") }
                )
                if (status.isNotBlank()) Text(status, color = Amber, fontSize = 12.sp)
            }
        },
        confirmButton = {
            Button(onClick = { onPair(jsonText) }, colors = ButtonDefaults.buttonColors(containerColor = Violet)) {
                Text("Verify & Pair")
            }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Close") } }
    )
}
