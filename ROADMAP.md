# Cyrus Link Roadmap: From Local Companion to an AI-First OS

Seven stages take **Cyrus Link** from an E2EE Linux + Android voice companion to an agent-first COSMIC desktop, with kernel-level primitives as a research track after that. Each stage ends in a tagged release with a measurable exit gate.

## Vision

1. **Claude brain, local biometrics:** Claude is the core reasoning and agentic brain for daily work. Voice recognition, speaker verification, and face recognition run **100% on-device** so biometric data never leaves the machine.
2. **Agentic COSMIC desktop:** The Pop!_OS COSMIC Wayland desktop becomes agent-first—understanding context across apps, windows, and tasks and helping proactively.
3. **AI-first lock screen to full desktop:** From the lock screen (local voice + face unlock, live briefings, safe quick actions) through the entire desktop as an AI-native shell.
4. **Kernel-level AI-first OS:** Permissions, scheduling, IPC, memory, and device I/O designed natively around private, local-first autonomous agents.

## Stages at a Glance

| Stage | Vision Layer | Exit Gate |
|---|---|---|
| **0. Harden the base** | Layer 1 | No audio or biometrics leave the machine by default; the AI cannot approve its own permissions |
| **1. Local senses v2** | Layer 1 | Face + voice good enough to unlock (<1 in 1,000 false accepts, <1s decision) |
| **2. AI-first lock screen** | Layer 3 (start) | 4 weeks of daily unlock with password fallback intact; `sudo` unchanged |
| **3. Agent-aware COSMIC desktop** | Layer 2 | Three daily workflows run end-to-end from desktop context; deny-listed apps never reach Claude |
| **4. Agent sandbox & scheduling (userspace)** | Layer 4 (groundwork) | Hostile test MCP tool cannot read `~/.ssh` or reach the network; all actions audited with cgroup |
| **5. AI-first shell** | Layer 3 (complete) | Cyrus COSMIC session is daily driver for a month; outside contributor installs from docs alone |
| **6. Kernel research track** | Layer 4 | Written design and measured BPF (`sched_ext`, BPF LSM) prototypes |

---

## Stage 0: Harden the Base
**Goal:** Make the codebase strictly uphold *"biometrics never leave, Claude gets text only"* before building further.

- **Local STT by default:** `whisper_local` is the default engine; cloud STT is opt-in with a visible HUD indicator, and owner voiceprint verification runs **before** any cloud call.
- **Offline-first TTS:** Piper local neural TTS as default; cloud voices strictly opt-in.
- **Human-only approvals:** Remove `approve_pending_permission` from the model's tools. Approvals come only from a HUD button, phone tap, or verified owner voice confirmation. Grants expire unless explicitly pinned.
- **Enforced risk tiers:** Red-tier shell commands and `create_custom_mcp_server` always require human confirmation.
- **Untrusted content boundaries:** Mark fetched web pages, logs, and MCP tool outputs as untrusted data in prompts.
- **Encrypted memory:** Encrypt `cyrus_brain.sqlite` (SQLCipher) with the key stored in the desktop Secret Service keyring.
- **Modular code shape:** Split `gemini_agent.py` into focused `brain`, `tools`, and `policy` modules.
- **Verification tests:** Egress test (voice pipeline in a network namespace allowing only the Claude API) + permission-policy / prompt-injection tests.

**Exit gate:** Egress test passes; an injected `"approve"` inside a fetched page cannot grant any permission.

---

## Stage 1: Local Senses v2
**Goal:** On-device biometrics accurate and spoof-resistant enough for daily unlock.

- **Speaker verification:** Upgrade from `resemblyzer` to GPU **ECAPA-TDNN** (SpeechBrain / WeSpeaker).
- **Voice anti-spoofing:** AASIST-style replay detector + random challenge phrases for high-risk actions.
- **Face recognition & liveness:** ArcFace embeddings via ONNX Runtime on CUDA with blink / head-turn liveness (or IR camera where hardware supports it; verify model licenses before bundling in MIT repo).
- **`cyrus-senses` service:** Single local process owning mic and camera, exposing only signed verdicts (`owner: bool`, `score`, `liveness`) over a Unix socket; encrypted templates.
- **Fusion policy:** Face + voice for unlock; voice alone for wake.

**Exit gate:** False accepts < 1 in 1,000 on local test set (other voices, TV, replayed audio, photo); unlock decision < 1s.

---

## Stage 2: AI-First Lock Screen
**Goal:** Unlock with local face + voice, view live briefings, and run safe quick actions without weakening login security.

- **`pam_cyrus`:** Small C/Rust PAM module querying `cyrus-senses` over a system socket (modeled on `fprintd`). Lock screen only; password fallback always works; fails closed on timeout; kept out of `sudo` and `polkit`.
- **COSMIC greeter/locker integration:** Patch/fork `cosmic-greeter` (Rust + `libcosmic`) to add a native Cyrus panel.
- **Privacy-gated live briefing:** Local Proactive Guardian alerts + schedule; nothing personal displayed until owner is verified.
- **Locked quick actions:** Strict allow-list only (media, timer, next event); everything else requires unlock.

**Exit gate:** 4 weeks of daily unlock including suspend/resume; password fallback verified; `sudo` untouched.

---

## Stage 3: Agent-Aware COSMIC Desktop
**Goal:** Cyrus understands active desktop context across apps and helps in place.

- **Context bus:** Focused window via COSMIC toplevel protocols, app content via AT-SPI2 accessibility tree, screenshots only via `xdg-desktop-portal` with visible consent indicator.
- **Native UI:** Replace GTK HUD with a `libcosmic` panel applet + `pop-launcher` plugin.
- **Action API:** Desktop actions over D-Bus exposed as scoped MCP tools.
- **Context minimization:** Local summarization (Ollama) before sending context to Claude + per-app deny-list (banking, password managers).

**Exit gate:** Three daily workflows (e.g., deploy check, PR review, meeting prep) run end-to-end from desktop context with zero copy-paste; deny-listed apps never appear in a Claude request (tested).

---

## Stage 4: Agent Sandbox & Scheduling (Userspace)
**Goal:** Every agent and tool runs with least privilege, measured and killable.

- **cgroups v2:** Each tool and MCP server runs as a systemd transient unit with CPU, memory, and I/O limits; voice pipeline gets priority.
- **Landlock + seccomp + netns:** Per-tool filesystem/TCP rules and network namespaces for offline tools.
- **Capability manifests:** Every tool declares required capabilities, reviewed on install; XDG portals for user-mediated file access.
- **eBPF audit:** `libbpf` / `Aya` logs every `exec`, out-of-sandbox file open, and outbound connection per agent cgroup.
- **GPU sharing policy:** Coordinate VRAM across Whisper, face/voice models, and local LLM.

**Exit gate:** Deliberately hostile test MCP server cannot read `~/.ssh` or reach the network; every action appears in the audit log tagged with its cgroup.

---

## Stage 5: AI-First Shell
**Goal:** From lock screen to full desktop, the agent is the primary interface.

- Dedicated **Cyrus COSMIC** login session.
- Task-centered workspaces created and arranged by the agent.
- Post-unlock briefing home screen and Cyrus-routed notifications.
- Reproducible OS image (`mkosi` / Pop!_OS-based) for outside testers.

**Exit gate:** Cyrus session is daily driver for a full month; an outside contributor installs and runs it from docs alone.

---

## Stage 6: Kernel Research Track
**Goal:** Kernel-level primitives for local agents built as loadable BPF programs before any kernel fork.

1. **Scheduling (`sched_ext`):** BPF scheduler prioritizing interactive agent cgroups (voice, UI) over background tasks.
2. **Permissions (BPF LSM):** Carry agent identity as a kernel security label and enforce capability manifests in-kernel.
3. **IPC:** Benchmark D-Bus and varlink first; prototype kernel IPC only if measurements justify it.
4. **Memory & I/O:** cgroup memory tiers and `io_uring` for fast model loading.
5. **Upstream-first:** Kernel patches only for concrete limits BPF cannot reach.

**Exit gate:** Written architecture design and measured prototypes.
