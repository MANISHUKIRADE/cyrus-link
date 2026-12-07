# Cyrus Link

[![License: MIT](https://img.shields.io/badge/License-MIT-7c3aed.svg)](LICENSE)
[![Platform: Linux Wayland + Android](https://img.shields.io/badge/Platform-Linux%20Wayland%20%2B%20Android-10b981.svg)](#architecture)
[![Security: E2EE X25519 + AES-256-GCM](https://img.shields.io/badge/Security-PGB--E2EE--v1-2563eb.svg)](SECURITY.md)

**A local-first, end-to-end encrypted Linux + Android AI companion** with **0.27s GPU voice recognition**, **256-dim neural owner voice lock**, a **floating Wayland HUD**, **SQLite Knowledge Graph + Reinforcement Learning memory**, and native **DevOps, Linux, Chrome, and MCP tools**.

<p align="center">
  <img src="docs/assets/demo-preview.gif" alt="Cyrus Link Live Demo" width="800" />
</p>

<p align="center">
  <img src="docs/assets/dashboard.png" alt="Cyrus Link Midnight Signal Dashboard" width="48%" />
  <img src="docs/assets/laptop-controls.png" alt="Cyrus Link Laptop & DevOps Controls" width="48%" />
</p>

> **Full narrated video**: [`demo/cyrus-demo.webm`](demo/cyrus-demo.webm) · **Download release & quickstart**: [Releases (`v1.0.0`)](https://github.com/MANISHUKIRADE/cyrus-link/releases)

---

## Why Cyrus Link?

Most open-source AI assistants are either chat-only UIs or fragile scripts. **Cyrus Link** runs as a real personal system daemon on your Linux laptop and pairs securely with your Android phone over Wi-Fi or a zero-knowledge relay:

| Capability | How Cyrus Link Does It |
| :--- | :--- |
| **0.27s GPU Multilingual Voice** | Local `faster-whisper` (`small`, CUDA `fp16` on NVIDIA GPU / `int8` CPU fallback) + Silero Neural VAD. Understands **English, Hindi, and Hinglish** natively, with optional Google Cloud Chirp 3 STT free-tier refinement (auto-falls back to local GPU once 60 free min/mo are used). |
| **256-dim Neural Owner Voice Lock** | 100% local `resemblyzer` GE2E speaker embeddings verify *your* voice before waking or sending any cloud request — ignoring other people in the room. |
| **Natural Spoken Voice (TTS)** | Google Cloud Chirp 3: HD (1M free chars/mo + hard monthly budget guard) with automatic free neural (`edge-tts`) & offline fallbacks, serialized via cross-process `flock` so alerts and replies never overlap or trigger the mic. |
| **Floating Wayland Layer-Shell HUD** | Non-intrusive GTK3 `gtk-layer-shell` overlay anchored bottom-right above all apps on COSMIC / Sway / Hyprland Wayland. |
| **SQLite Knowledge Graph + RL Memory** | Native relational graph (`graph_nodes` / `graph_edges` with multi-hop BFS recall), cross-channel episodic memory (Voice ↔ Web ↔ Android), and a **Reinforcement Learning Q-score habit engine** that learns from verbal praise/corrections and UI 👍/👎 feedback. |
| **DevOps & Linux Power Toolkit** | Native tools for listening ports (`kill_port`), Docker (`ps`, secret-redacted `logs`, `restart`), Git & GitHub CI (`gh`), systemd, `~/.ssh/config` aliases, Wi-Fi/VPN, Bluetooth, PipeWire audio switching, `journalctl`, `apt`/Flatpak, Pop!_OS power profiles, and proactive `port_down` / `log_error` watchers. |
| **Chrome, In-App & MCP Bridge** | Direct Google Chrome control (tabs, bookmarks, read-only history search, CDP), cross-app piping (Chrome ↔ Editor ↔ Clipboard ↔ Terminal), plus dynamic **Model Context Protocol (MCP)** presets and on-the-fly custom Python MCP server creation. |
| **End-to-End Encrypted Phone Bridge** | `PGB-E2EE-v1`: ephemeral X25519 + Ed25519 signatures + HKDF-SHA256 + AES-256-GCM with 6-digit SAS verification. Works over LAN Wi-Fi or a zero-knowledge WebSocket relay. |
| **Automatic Secret Redaction** | Scrubs API keys (`sk-*`, `AIza*`, `AKIA*`, `ghp_*`), Bearer tokens, JWTs, PEM private keys, and `.env` secrets before terminal/Docker/log outputs ever reach an LLM. |

---

## Architecture

```text
┌─────────────────────────────┐         PGB-E2EE-v1 (X25519 + AES-256-GCM)        ┌──────────────────────────────┐
│  Android App / Web PWA      │ ◄───────────────────────────────────────────────► │  Zero-Knowledge Relay (opt.) │
│  (Chat, Voice, DevOps,      │                                                   └──────────────┬───────────────┘
│   Trackpad, Files, Alerts)  │                                                                  │
└─────────────────────────────┘                                                                  ▼
                                                                                  ┌──────────────────────────────┐
┌─────────────────────────────┐   PipeWire + faster-whisper (RTX GPU / CPU)       │  Linux Laptop Daemon         │
│  Always-On Voice + HUD      │ ◄───────────────────────────────────────────────► │  • Claude Sonnet/Opus + Gemini │
│  • 256-dim Neural Lock      │   Cross-process TTS lock + Wayland Layer-Shell    │  • SQLite Graph + RL Memory  │
│  • English/Hindi/Hinglish   │                                                   │  • DevOps, Linux, Chrome, MCP│
└─────────────────────────────┘                                                   │  • Proactive Guardian        │
                                                                                  └──────────────────────────────┘
```

---

## Quick Start (Linux — 1-Line Install)

```bash
curl -fsSL https://raw.githubusercontent.com/MANISHUKIRADE/cyrus-link/main/scripts/quickstart.sh | bash
```

Or clone manually:
```bash
git clone https://github.com/MANISHUKIRADE/cyrus-link.git
cd cyrus-link
bash scripts/install-linux.sh
```

1. **Add your AI key** (Claude OAuth via `ant auth login`, `ANTHROPIC_API_KEY`, or `GEMINI_API_KEY`) to `~/.config/pixel-gemini-bridge/env`:
   ```bash
   export ANTHROPIC_API_KEY="your-claude-api-key"
   # or: export GEMINI_API_KEY="your-gemini-api-key"
   ```
2. **Enable & start the background services**:
   ```bash
   systemctl --user daemon-reload
   systemctl --user enable --now pixel-gemini-bridge.service sirius-voice.service cyrus-hud.service
   ```
3. **Open the local dashboard**: visit **`http://127.0.0.1:8764/`** → **Settings → Owner voice lock** to record 2–3 short 4s samples of your voice.
4. **Pair your Android phone**: run `gemini-laptop pair --tls` and paste the pairing payload into the Android app or PWA.

---

## Project Structure

- `laptop-daemon/` — Core Python E2EE daemon, Claude/Gemini agent, SQLite Knowledge Graph + RL engine, DevOps/Linux/Chrome/MCP tools, voice listener (`faster-whisper` + `resemblyzer`), Proactive Guardian, and Wayland HUD.
- `web-pwa/` — Zero-dependency Midnight Signal Web PWA (chat, orb visualizer, DevOps ports/containers, terminal, files, settings, voice enrollment).
- `android-app/` — Native Jetpack Compose Android companion app (with GitHub Actions APK build workflow in `.github/workflows/build-android-apk.yml`).
- `relay-server/` — Optional zero-knowledge WebSocket relay for remote internet access.
- `protocol/` & `tests/` — Wire protocol specification and WebCrypto ↔ Python E2EE interoperability tests.

---

## Running Tests

```bash
# Python unit & E2EE integration suite (24 tests)
PYTHONPATH=laptop-daemon python3 -m unittest discover -s laptop-daemon/tests -v

# Web PWA syntax & WebCrypto <-> Python E2EE interop
node --check web-pwa/app.js
node tests/test_webcrypto_interop.mjs
```

---

## Security & License

- See [SECURITY.md](SECURITY.md) for the full encryption, loopback CSRF, and secret-redaction model.
- Released under the [MIT License](LICENSE). Contributions welcome — see [CONTRIBUTING.md](CONTRIBUTING.md).
