# Pixel Gemini Bridge — Architecture & Security Blueprint

**Pixel Gemini Bridge** turns your Linux laptop into a **Gemini-powered smart assistant** and gives your **Pixel 11** full, end-to-end encrypted remote control over both **local Wi-Fi** and **anywhere on the internet**.

## System Overview

```mermaid
flowchart LR
    subgraph Pixel["Pixel 11 (Android App or Mobile PWA)"]
        UI["Gemini Chat/Voice, System, Touchpad, Terminal, Files"]
        E2E_P["E2EE Engine (Ed25519 + X25519 + HKDF-SHA256 + AES-256-GCM)"]
        UI --> E2E_P
    end

    subgraph Transport["Dual-Path Transport (Auto-Failover)"]
        LAN["Direct Local Wi-Fi (mDNS + WS/WSS)"]
        RELAY["Zero-Knowledge Internet Relay / Tailscale"]
    end

    subgraph Laptop["Linux Laptop Daemon (COSMIC / Wayland / X11)"]
        E2E_L["E2EE Engine + Device Trust Store + Audit Log"]
        GEMINI["Gemini Smart Assistant (Tool Calling + Local CLI)"]
        CTRL["System, Media, Touchpad/Keyboard, Clipboard, Files, Shell"]
        E2E_L --> GEMINI
        E2E_L --> CTRL
        GEMINI --> CTRL
    end

    E2E_P <-->|"Same Wi-Fi (Lowest Latency)"| LAN <--> E2E_L
    E2E_P <-->|"Anywhere Over Internet (Opaque Ciphertext Only)"| RELAY <--> E2E_L
```

## Components

| Directory | Purpose | Stack |
|---|---|---|
| `protocol/` | `PGB-E2EE-v1` wire protocol specification & cross-platform crypto test vectors | Markdown + JSON |
| `laptop-daemon/` | Always-on Linux daemon, E2EE server, Gemini AI agent with laptop tool calling, local desktop CLI, mDNS advertiser, relay client, and OS controllers | Python 3.12 (`cryptography`, `psutil`, zero mandatory framework deps) |
| `relay-server/` | Zero-knowledge WebSocket relay so your Pixel 11 reaches your laptop through NAT/firewalls without opening router ports | Python 3.12 + Dockerfile |
| `web-pwa/` | Instant-use Mobile PWA served locally or hosted; implements exact same WebCrypto E2EE protocol | HTML/CSS/JS (WebCrypto API) |
| `android-app/` | Native Pixel 11 app with Material You dynamic color, Biometric lock, QR pairing, voice Gemini chat, native trackpad, media/system controls, terminal, and files | Kotlin + Jetpack Compose + Material 3 |

## Security Architecture (Zero-Trust E2EE)

Even if you connect through a public Wi-Fi hotspot or a cloud relay server, **no intermediary can read, modify, replay, or forge a single command**.

1. **Self-Certifying Device Identities (Ed25519)**
   - Both Laptop and Pixel 11 generate long-term `Ed25519` keypairs on first launch.
   - `device_id = SHA-256(ed25519_raw_public_key)[:16].hex()` (32 hex chars).
   - Laptop private key is saved with `0600` permissions under `~/.config/pixel-gemini-bridge/`.
   - Android private key is stored in hardware-backed `EncryptedSharedPreferences` / Android Keystore and gated by `BiometricPrompt` (fingerprint/face on Pixel 11).

2. **Out-of-Band QR Pairing + SAS Verification**
   - Running `python3 -m laptop_daemon pair` creates a single-use, 120-second 256-bit `pairing_token` and displays a terminal QR code + manual code.
   - Pairing exchanges Ed25519 public keys with mutual signatures and computes a **6-digit Short Authentication String (SAS)** derived from both public keys so you can confirm there is no MITM.
   - Paired devices can be listed or revoked instantly (`devices list`, `devices revoke <id>`).

3. **Forward-Secret Mutual Handshake (`PGB-E2EE-v1`)**
   - Every connection generates fresh **ephemeral X25519** keypairs on both sides and signs the full handshake transcript with the devices' long-term **Ed25519** keys.
   - Compromising a long-term key later cannot decrypt past sessions (**Perfect Forward Secrecy**).
   - **HKDF-SHA256** bound to `SHA-256(transcript)` derives independent directional keys (`c2s_key`, `s2c_key`), 4-byte nonce prefixes, and an 8-byte `session_id`.

4. **Authenticated Encryption & Replay Protection**
   - Every message uses **AES-256-GCM** with a 12-byte nonce (`4-byte prefix || 8-byte big-endian monotonic sequence number`).
   - Associated Authenticated Data (`PGB-FRAME-V1|<sid>|<dir>|<seq>`) prevents frame reordering, reflection, or cross-session splicing.
   - Receivers enforce strictly increasing sequence numbers and terminate the session immediately on tag failure or replay.

5. **Defense-in-Depth Safety Controls on Laptop**
   - **Per-device Capability Scopes**: `gemini`, `system`, `media`, `input`, `clipboard`, `files`, `shell`.
   - **Sandboxed File Root**: File operations default to `$HOME` with path-traversal protection.
   - **Shell Guardrails**: Dangerous destructive commands (`rm -rf /`, `mkfs`, `dd of=/dev/...`, etc.) are blocked by policy unless explicitly overridden, and every action is recorded in `~/.config/pixel-gemini-bridge/audit.jsonl`.
   - **Local Kill Switch**: Stopping the daemon or revoking a device immediately severs active local and relay sessions.

## Connectivity Modes (Local + Anywhere)

1. **Same Wi-Fi (Direct)**: Laptop advertises `_geminibridge._tcp.local` via mDNS on port `8765`. Pixel 11 discovers and connects directly with sub-10ms latency (ideal for touchpad & keyboard).
2. **Anywhere Over Internet (Option A — Self-Hosted Relay)**: Deploy `relay-server/` to any VPS, Cloud Run, or Fly.io with TLS (`wss://`). The laptop holds an outbound WebSocket to the relay; Pixel 11 connects to the same relay. Only `PGB-E2EE-v1` ciphertext ever crosses the relay.
3. **Anywhere Over Internet (Option B — Tailscale / WireGuard)**: Install Tailscale on both Linux laptop and Pixel 11, then set the laptop's `100.x.y.z` Tailscale IP as the remote endpoint — gives you **double encryption** (WireGuard + `PGB-E2EE-v1`) with zero external server!
