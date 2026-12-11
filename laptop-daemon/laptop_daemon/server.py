"""
Pixel Gemini Bridge — Main E2EE Laptop Daemon Server & Relay Client.

Serves:
- Direct local Wi-Fi WebSocket (/ws) + Mobile PWA static assets (/)
- Outbound encrypted tunnel to a zero-knowledge Internet Relay (auto-reconnecting)
- Unified PGB-E2EE-v1 session & command dispatcher with scope checks and audit log
"""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import hmac
import json
import logging
import os
import secrets
import ssl
import time
from pathlib import Path
from typing import Any

from .config_store import AssistantConfigStore
from .controllers import (
    ClipboardFileController,
    InputController,
    SystemController,
    TerminalController,
)
from .crypto import (
    ALL_SCOPES,
    AuthError,
    CryptoError,
    DeviceIdentity,
    E2EESession,
    PROTOCOL_VERSION,
    ReplayError,
    ServerHandshake,
    TrustStore,
    b64u_encode,
)
from .discovery import MDNSAdvertiser, detect_lan_ip, render_svg_qr
from .gemini_agent import GeminiLaptopAgent
from .mcp_bridge import McpBridge
from .memory_harness import CyrusBrainStore
from .proactive import ProactiveAlert, ProactiveGuardian
from .tls import cert_sha256_fingerprint
from .voice_sirius import speak_text
from .ws_lite import HTTPWebSocketServer, WebSocketClosed, WebSocketConnection, ws_connect

log = logging.getLogger("pixel_gemini_bridge")

CMD_TO_SCOPE = {
    "ping": None,
    "session_ready": None,
    "gemini.ask": "gemini",
    "system.status": "system",
    "system.volume": "system",
    "system.mute": "system",
    "system.brightness": "system",
    "system.lock": "system",
    "system.suspend": "system",
    "system.notify": "system",
    "system.open": "system",
    "apps.list": "system",
    "disk.analyze": "system",
    "screen.snapshot": "system",
    "proactive.alerts": "system",
    "proactive.rules": "system",
    "proactive.add_rule": "system",
    "proactive.remove_rule": "system",
    "proactive.dismiss": "system",
    "proactive.brief": "system",
    "proactive.check_now": "system",
    "config.get": "system",
    "config.set": "system",
    "voice.test": "system",
    "voice.history": "system",
    "memory.episodes": "system",
    "devops.snapshot": "system",
    "devops.action": "shell",
    "graph.stats": "system",
    "graph.upsert": "system",
    "rl.status": "system",
    "rl.feedback": "system",
    "harness.summary": "system",
    "media.control": "media",
    "input.mouse_move": "input",
    "input.mouse_click": "input",
    "input.mouse_scroll": "input",
    "input.type_text": "input",
    "input.key_combo": "input",
    "clipboard.get": "clipboard",
    "clipboard.set": "clipboard",
    "files.list": "files",
    "files.search": "files",
    "files.read_chunk": "files",
    "files.write_chunk": "files",
    "terminal.exec": "shell",
}


class _LocalUISession:
    """Minimal session stand-in for commands issued by the laptop's own localhost UI."""

    session_id = "localhost-ui"
    peer_device_id = "localhost-ui"
    scopes = sorted({s for s in CMD_TO_SCOPE.values() if s})


class AuditLogger:
    """Append-only JSONL audit log for security visibility."""

    def __init__(self, path: Path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, event: str, **fields: Any) -> None:
        entry = {"ts": int(time.time()), "event": event, **fields}
        try:
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, separators=(",", ":")) + "\n")
        except OSError:
            pass


class BridgeDaemon:
    """Coordinates local E2EE server, relay client, controllers, and Gemini assistant."""

    def __init__(
        self,
        config_dir: Path,
        host: str = "0.0.0.0",
        port: int = 8765,
        relay_url: str | None = None,
        static_dir: Path | None = None,
        file_root: Path | None = None,
        gemini_api_key: str | None = None,
        gemini_model: str | None = None,
        claude_api_key: str | None = None,
        claude_model: str | None = None,
        ai_provider: str | None = None,
        ssl_context: ssl.SSLContext | None = None,
        enable_mdns: bool = True,
        enable_proactive: bool = True,
        proactive_interval: float = 60.0,
    ):
        self.config_dir = config_dir
        self.config_dir.mkdir(parents=True, exist_ok=True)
        self.local_token = secrets.token_urlsafe(32)
        self._write_local_token()
        self.identity = DeviceIdentity.load_or_create(self.config_dir / "identity.json")
        self.trust_store = TrustStore(self.config_dir / "paired_devices.json")
        self.config_store = AssistantConfigStore(self.config_dir)
        self.brain_store = CyrusBrainStore(self.config_dir)
        self.mcp_bridge = McpBridge(self.config_dir)
        self.mcp_bridge.ensure_template()
        self.audit = AuditLogger(self.config_dir / "audit.jsonl")

        self.system_ctrl = SystemController()
        self.input_ctrl = InputController()
        self.file_ctrl = ClipboardFileController(root_dir=file_root)
        self.term_ctrl = TerminalController(default_cwd=file_root)
        self.proactive = ProactiveGuardian(
            config_dir=self.config_dir,
            system_ctrl=self.system_ctrl,
            on_alert=self._broadcast_proactive_alert,
            check_interval=proactive_interval,
            notify_desktop=enable_proactive,
        )
        self.gemini = GeminiLaptopAgent(
            system_ctrl=self.system_ctrl,
            input_ctrl=self.input_ctrl,
            file_ctrl=self.file_ctrl,
            term_ctrl=self.term_ctrl,
            api_key=gemini_api_key,
            model=gemini_model,
            claude_api_key=claude_api_key,
            claude_model=claude_model,
            default_provider=ai_provider,
            proactive_guardian=self.proactive,
            config_store=self.config_store,
            brain_store=self.brain_store,
            mcp_bridge=self.mcp_bridge,
        )
        self.proactive.brain_store = self.brain_store
        self.proactive.agent = self.gemini
        self.proactive.config_store = self.config_store

        self.host = host
        self.port = port
        self.local_http_port = (port - 1) if (ssl_context is not None and port > 1) else 0
        self.relay_url = relay_url
        self.static_dir = static_dir
        self.ssl_context = ssl_context
        self.enable_mdns = enable_mdns
        self.enable_proactive = enable_proactive

        self._http_ws = HTTPWebSocketServer(
            host=self.host,
            port=self.port,
            ws_handler=self._handle_local_ws,
            static_dir=self.static_dir,
            http_handler=self._handle_http,
            ssl_context=self.ssl_context,
        )
        self._local_plain_ui: HTTPWebSocketServer | None = (
            HTTPWebSocketServer(
                host="127.0.0.1",
                port=self.local_http_port,
                ws_handler=self._handle_local_ws,
                static_dir=self.static_dir,
                http_handler=self._handle_http,
                ssl_context=None,
            )
            if self.local_http_port > 0
            else None
        )
        self._mdns: MDNSAdvertiser | None = None
        self._relay_task: asyncio.Task[None] | None = None
        self._relay_conn: WebSocketConnection | None = None
        self._relay_sessions: dict[str, E2EESession] = {}
        self._local_sessions: dict[WebSocketConnection, E2EESession] = {}
        self._io_pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="cyrus-io")
        self._input_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="cyrus-input")
        self._running = False

    def create_pairing_payload(
        self, ttl_seconds: int = 120, scopes: list[str] | None = None
    ) -> dict[str, Any]:
        pt = self.trust_store.create_pairing_token(ttl_seconds=ttl_seconds, scopes=scopes)
        scheme = "wss" if self.ssl_context else "ws"
        lan_ip = detect_lan_ip()
        payload: dict[str, Any] = {
            "v": PROTOCOL_VERSION,
            "laptop_id": self.identity.device_id,
            "laptop_name": self.identity.name,
            "laptop_ed25519_pub": self.identity.public_b64,
            "local_url": f"{scheme}://{lan_ip}:{self.port}/ws",
            "token": pt.token,
            "exp": pt.expires_at,
        }
        if self.ssl_context:
            fp = cert_sha256_fingerprint(self.config_dir / "tls_cert.pem")
            if fp:
                payload["tls_cert_sha256"] = fp
        if self.relay_url:
            payload["relay_url"] = self.relay_url
        self.audit.record("pair_token_created", exp=pt.expires_at, scopes=pt.scopes)
        return payload

    def _apply_config_updates(self, updates: dict[str, Any]) -> dict[str, Any]:
        cfg = self.config_store.save(updates)
        if updates.get("GEMINI_API_KEY"):
            self.gemini.api_key = str(updates["GEMINI_API_KEY"]).strip()
        if updates.get("ANTHROPIC_API_KEY"):
            self.gemini.claude_api_key = str(updates["ANTHROPIC_API_KEY"]).strip()
        if cfg.get("gemini_model"):
            self.gemini.model = cfg["gemini_model"]
        if cfg.get("claude_model"):
            self.gemini.claude_model = cfg["claude_model"]
        if cfg.get("ai_provider"):
            self.gemini.default_provider = cfg["ai_provider"]
        self.audit.record("config_updated", keys=sorted(k for k in updates.keys() if "KEY" not in k))
        return self.config_store.public_state()

    def _write_local_token(self) -> None:
        token_path = self.config_dir / "local_token"
        tmp = token_path.with_suffix(".tmp")
        tmp.write_text(self.local_token, encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, token_path)

    def _is_valid_local_token(self, headers: dict[str, str]) -> bool:
        tok = headers.get("x-cyrus-token", "").strip()
        if not tok:
            auth = headers.get("authorization", "").strip()
            if auth.lower().startswith("bearer "):
                tok = auth[7:].strip()
        return bool(tok) and hmac.compare_digest(tok, self.local_token)

    def _handle_http(
        self,
        method: str,
        path: str,
        body: bytes = b"",
        peer_ip: str = "",
        headers: dict[str, str] | None = None,
    ) -> Any:
        headers = headers or {}
        if (
            method == "GET"
            and path in ("/", "/index.html")
            and peer_ip in ("127.0.0.1", "::1", "::ffff:127.0.0.1")
            and self.static_dir is not None
        ):
            idx = self.static_dir / "index.html"
            if idx.is_file():
                html = idx.read_text(encoding="utf-8")
                meta = f'<meta name="cyrus-local-token" content="{self.local_token}" />'
                if "</head>" in html:
                    html = html.replace("</head>", f"  {meta}\n</head>", 1)
                else:
                    html = meta + html
                return 200, "text/html; charset=utf-8", html.encode("utf-8")

        if method == "GET" and path == "/health":
            res = json.dumps(
                {
                    "ok": True,
                    "v": PROTOCOL_VERSION,
                    "laptop_id": self.identity.device_id,
                    "laptop_name": self.identity.name,
                    "gemini_configured": bool(self.gemini.api_key),
                    "claude_configured": bool(self.gemini.provider_status()["claude"]),
                    "ai_providers": self.gemini.provider_status(),
                    "relay_configured": bool(self.relay_url),
                }
            ).encode("utf-8")
            return 200, "application/json", res

        # Strictly localhost-only local UI endpoints (never reachable from LAN/Internet!)
        if path.startswith("/api/local/"):
            if peer_ip not in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
                return 403, "application/json", b'{"ok":false,"error":"Localhost only"}'
            # DNS-rebinding guard: the browser must be talking to a loopback hostname.
            host_hdr = headers.get("host", "")
            host_name = host_hdr.rsplit(":", 1)[0].strip("[]").lower() if host_hdr else ""
            if headers and host_name not in ("127.0.0.1", "localhost", "::1"):
                return 403, "application/json", b'{"ok":false,"error":"Invalid host"}'
            # CSRF guard: state-changing calls need a custom header that cross-site
            # pages cannot send without a CORS preflight (which we never approve).
            if method == "POST" and headers and headers.get("x-cyrus-local") != "1":
                return 403, "application/json", b'{"ok":false,"error":"Missing local UI header"}'
            # Per-boot local auth token guard: prevents unauthorized local processes
            # from calling /api/local/* without read access to ~/.config/.../local_token.
            if not self._is_valid_local_token(headers):
                return 403, "application/json", b'{"ok":false,"error":"Invalid or missing local auth token"}'
            if method == "POST" and path == "/api/local/cmd":
                return self._handle_local_cmd(body)
            if method == "GET" and path == "/api/local/config":
                return 200, "application/json", json.dumps(
                    {"ok": True, **self.config_store.public_state(), "ai_providers": self.gemini.provider_status()}
                ).encode("utf-8")
            if method == "POST" and path == "/api/local/config":
                try:
                    updates = json.loads(body.decode("utf-8") or "{}")
                    state = self._apply_config_updates(updates)
                    return 200, "application/json", json.dumps({"ok": True, **state}).encode("utf-8")
                except Exception as exc:
                    return 400, "application/json", json.dumps({"ok": False, "error": str(exc)}).encode("utf-8")
            if method == "POST" and path == "/api/local/test-voice":
                req = json.loads(body.decode("utf-8") or "{}")
                cfg = self.config_store.load()
                text = str(req.get("text") or f"Hello! I am {cfg['assistant_name']}, ready to help you.")

                async def _speak() -> tuple[int, str, bytes]:
                    used = await asyncio.to_thread(
                        speak_text,
                        text,
                        tts_engine=str(req.get("tts_engine") or cfg["tts_engine"]),
                        tts_voice=str(req.get("tts_voice") or cfg["tts_voice"]),
                        config_dir=self.config_dir,
                        gcp_project_id=cfg.get("gcp_project_id", ""),
                        monthly_budget_usd=float(cfg.get("monthly_budget_usd", 8.50)),
                    )
                    return 200, "application/json", json.dumps({"ok": True, "engine_used": used}).encode("utf-8")

                return _speak()
            if method == "GET" and path == "/api/local/voice-history":
                return 200, "application/json", json.dumps(
                    {
                        "ok": True,
                        "history": self.config_store.read_voice_history(),
                        "episodes": self.brain_store.recent_episodes(limit=20, max_age_seconds=7 * 86400),
                    }
                ).encode("utf-8")
            if method == "GET" and path == "/api/local/episodes":
                return 200, "application/json", json.dumps(
                    {"ok": True, "episodes": self.brain_store.recent_episodes(limit=25, max_age_seconds=7 * 86400)}
                ).encode("utf-8")
            if method == "GET" and path == "/api/local/rl":
                return 200, "application/json", json.dumps(self.brain_store.rl_summary(limit=15)).encode("utf-8")
            if method == "POST" and path == "/api/local/rl":
                req = json.loads(body.decode("utf-8") or "{}")
                if req.get("action") == "delete" and req.get("policy_id"):
                    ok = self.brain_store.delete_rl_policy(str(req["policy_id"]))
                    return 200, "application/json", json.dumps({"ok": ok}).encode("utf-8")
                res = self.brain_store.record_rl_feedback(
                    reward=float(req.get("reward", 1.0)),
                    prompt=str(req.get("prompt", "")),
                    reply=str(req.get("reply", "")),
                    tools=list(req.get("tools") or []),
                    lesson=str(req.get("lesson", "")),
                    context_tag=str(req.get("context_tag", "general")),
                    source=str(req.get("source", "explicit_ui")),
                )
                return 200, "application/json", json.dumps(res).encode("utf-8")
            if method == "GET" and path == "/api/local/devops":
                async def _devops_get() -> tuple[int, str, bytes]:
                    snap = await asyncio.to_thread(self.gemini.devops_ctrl.snapshot)
                    return 200, "application/json", json.dumps(snap).encode("utf-8")

                return _devops_get()
            if method == "POST" and path == "/api/local/devops":
                req = json.loads(body.decode("utf-8") or "{}")
                action = str(req.get("action") or "")

                async def _devops_post() -> tuple[int, str, bytes]:
                    dc = self.gemini.devops_ctrl
                    if action == "kill_port":
                        res = await asyncio.to_thread(dc.kill_port, int(req.get("port", 0)))
                    elif action == "docker_restart":
                        res = await asyncio.to_thread(dc.docker_restart, str(req.get("container", "")))
                    elif action == "docker_logs":
                        res = await asyncio.to_thread(dc.docker_logs, str(req.get("container", "")), int(req.get("tail", 80)))
                    elif action == "systemd_restart":
                        res = await asyncio.to_thread(dc.systemd_restart, str(req.get("service", "")), True)
                    elif action == "git_status":
                        res = await asyncio.to_thread(dc.git_status_summary, str(req.get("repo_path", "")))
                    else:
                        return 400, "application/json", b'{"ok":false,"error":"Unknown devops action"}'
                    return 200, "application/json", json.dumps(res).encode("utf-8")

                return _devops_post()
            if method == "GET" and path == "/api/local/hud-state":
                from .hud_overlay import HUD_STATE_PATH

                st = {"state": "idle"}
                if HUD_STATE_PATH.is_file():
                    try:
                        st = json.loads(HUD_STATE_PATH.read_text(encoding="utf-8"))
                    except Exception:
                        pass
                return 200, "application/json", json.dumps({"ok": True, "hud": st}).encode("utf-8")
            if method == "GET" and path == "/api/local/voiceprint":
                from .speaker_auth import VoiceprintStore

                return 200, "application/json", json.dumps(
                    {"ok": True, **VoiceprintStore(self.config_dir).status()}
                ).encode("utf-8")
            if method == "POST" and path == "/api/local/voiceprint":
                from .speaker_auth import VoiceprintStore
                from .voice_sirius import record_and_enroll_voiceprint

                req = json.loads(body.decode("utf-8") or "{}")
                action = str(req.get("action") or "enroll")
                if action == "clear":
                    res = VoiceprintStore(self.config_dir).clear()
                    return 200, "application/json", json.dumps(res).encode("utf-8")
                cfg = self.config_store.load()

                async def _enroll() -> tuple[int, str, bytes]:
                    res = await asyncio.to_thread(
                        record_and_enroll_voiceprint,
                        self.config_dir,
                        mic_device=cfg.get("mic_device", ""),
                        seconds=float(req.get("seconds", 4.0)),
                        owner=str(req.get("owner") or "Sirus"),
                    )
                    return 200, "application/json", json.dumps(res).encode("utf-8")

                return _enroll()
            if method == "GET" and path == "/api/local/usage":
                return 200, "application/json", json.dumps(
                    self.brain_store.ai_usage_summary()
                ).encode("utf-8")
            if method == "GET" and path == "/api/local/llm":
                cfg = self.config_store.load()
                st = self.gemini.local_llm.status(
                    base_url=cfg.get("local_llm_url") or "http://127.0.0.1:11434",
                    preferred_model=cfg.get("local_llm_model") or "",
                )
                return 200, "application/json", json.dumps(st).encode("utf-8")
            if method == "POST" and path == "/api/local/llm":
                req = json.loads(body.decode("utf-8") or "{}")
                cfg = self.config_store.load()

                async def _test_llm() -> tuple[int, str, bytes]:
                    res = await asyncio.to_thread(
                        self.gemini.local_llm.delegate_task,
                        task=str(req.get("task") or "Say hello in one short sentence and confirm you are ready."),
                        context=str(req.get("context") or ""),
                        model=str(req.get("model") or cfg.get("local_llm_model") or ""),
                        base_url=str(req.get("base_url") or cfg.get("local_llm_url") or "http://127.0.0.1:11434"),
                    )
                    if res.get("ok"):
                        self.brain_store.record_ai_usage(
                            "local_llm",
                            str(res.get("model", "local")),
                            int(res.get("input_tokens", 0)),
                            int(res.get("output_tokens", 0)),
                            session_key="localhost-ui",
                        )
                    return 200, "application/json", json.dumps(res).encode("utf-8")

                return _test_llm()
            if method == "GET" and path == "/api/local/permissions":
                return 200, "application/json", json.dumps(
                    self.brain_store.list_permissions()
                ).encode("utf-8")
            if method == "POST" and path == "/api/local/permissions":
                req = json.loads(body.decode("utf-8") or "{}")
                action = str(req.get("action") or "approve")
                if action == "revoke":
                    ok = self.brain_store.revoke_permission_grant(str(req.get("permission") or ""))
                    return 200, "application/json", json.dumps({"ok": ok}).encode("utf-8")
                req_id = str(req.get("id") or "")
                remember_always = bool(req.get("always", False))

                async def _resolve() -> tuple[int, str, bytes]:
                    res = await asyncio.to_thread(
                        self.gemini.resolve_and_execute_permission,
                        req_id,
                        decision="approve" if action == "approve" else "deny",
                        remember_always=remember_always,
                    )
                    return 200, "application/json", json.dumps(res).encode("utf-8")

                return _resolve()
            if method == "GET" and path == "/api/local/tasks":
                return 200, "application/json", json.dumps(
                    {"ok": True, "tasks": self.brain_store.list_tasks(include_done=True)}
                ).encode("utf-8")
            if method == "POST" and path == "/api/local/tasks":
                req = json.loads(body.decode("utf-8") or "{}")
                if req.get("action") == "cancel":
                    ok = self.brain_store.cancel_task(str(req.get("id") or ""))
                    return 200, "application/json", json.dumps({"ok": ok}).encode("utf-8")
                res = self.brain_store.create_task(
                    title=str(req.get("title") or ""),
                    delay_seconds=int(req.get("delay_seconds", 60)),
                    repeat_seconds=int(req.get("repeat_seconds", 0)),
                    action_prompt=str(req.get("action_prompt") or ""),
                    speak_notify=bool(req.get("speak_notify", True)),
                )
                return 200, "application/json", json.dumps(res).encode("utf-8")
            if method == "GET" and path == "/api/local/graph":
                return 200, "application/json", json.dumps(
                    {"ok": True, **self.brain_store.graph_stats(limit=20)}
                ).encode("utf-8")
            if method == "POST" and path == "/api/local/graph":
                req = json.loads(body.decode("utf-8") or "{}")
                res = self.brain_store.graph_upsert_fact(
                    subject=str(req.get("subject", "")),
                    relation=str(req.get("relation", "")),
                    target=str(req.get("target", "")),
                    subject_type=str(req.get("subject_type", "entity")),
                    target_type=str(req.get("target_type", "entity")),
                )
                return 200, "application/json", json.dumps(res).encode("utf-8")
            if method == "POST" and path == "/api/local/pair":
                payload = self.create_pairing_payload(ttl_seconds=180)
                payload_json = json.dumps(payload, separators=(",", ":"))
                qr_svg = render_svg_qr(payload_json)
                return 200, "application/json", json.dumps(
                    {
                        "ok": True,
                        "payload": payload,
                        "payload_json": payload_json,
                        "qr_svg": qr_svg,
                        "expires_in": 180,
                    }
                ).encode("utf-8")
            if method == "GET" and path == "/api/local/harness":
                return 200, "application/json", json.dumps(
                    {
                        **self.brain_store.harness_summary(),
                        "memories": self.brain_store.recall(limit=25),
                        "mcp": self.mcp_bridge.list_configured_servers(),
                        "browsers": self.system_ctrl.list_browsers(),
                    }
                ).encode("utf-8")
            if method == "POST" and path == "/api/local/ask":
                req = json.loads(body.decode("utf-8") or "{}")
                sess_key = str(req.get("session_key") or "localhost-ui")[:64]

                async def _ask() -> tuple[int, str, bytes]:
                    res = await asyncio.to_thread(
                        self.gemini.ask,
                        prompt=str(req.get("prompt", "")),
                        session_key=sess_key,
                        provider=req.get("provider"),
                    )
                    return 200, "application/json", json.dumps(res).encode("utf-8")

                return _ask()
        return None

    # Commands the laptop's own browser UI may run directly (no pairing needed).
    LOCAL_UI_COMMANDS = frozenset(
        c for c in CMD_TO_SCOPE if c not in ("session_ready", "gemini.ask", "config.set")
    )

    def _handle_local_cmd(self, body: bytes) -> Any:
        try:
            req = json.loads(body.decode("utf-8") or "{}")
        except (ValueError, UnicodeDecodeError):
            return 400, "application/json", b'{"ok":false,"error":"Invalid JSON"}'
        cmd = str(req.get("cmd", ""))
        args = req.get("args") or {}
        if cmd not in self.LOCAL_UI_COMMANDS or not isinstance(args, dict):
            return 400, "application/json", json.dumps(
                {"ok": False, "error": f"Command not available locally: {cmd}"}
            ).encode("utf-8")
        if cmd != "input.mouse_move":
            self.audit.record("command", peer="localhost-ui", client_id="localhost-ui", cmd=cmd)
        local_session = _LocalUISession()

        async def _run() -> tuple[int, str, bytes]:
            try:
                result = await asyncio.to_thread(self._execute_sync_command, cmd, args, local_session)
            except Exception as exc:  # pragma: no cover - defensive
                result = {"ok": False, "error": str(exc)}
            return 200, "application/json", json.dumps({"cmd": cmd, **result}).encode("utf-8")

        return _run()

    async def start(self) -> int:
        self._running = True
        bound_port = await self._http_ws.start()
        self.port = bound_port
        if self._local_plain_ui is not None:
            try:
                await self._local_plain_ui.start()
            except OSError as exc:
                log.warning("Could not bind localhost UI on 127.0.0.1:%d: %s", self.local_http_port, exc)
                self._local_plain_ui = None
        if self.enable_mdns:
            self._mdns = MDNSAdvertiser(self.identity.name, self.identity.device_id, self.port)
            self._mdns.start()
        if self.relay_url:
            self._relay_task = asyncio.create_task(self._relay_loop())
        if self.enable_proactive:
            await self.proactive.start()
        self.audit.record("daemon_started", port=self.port, relay=bool(self.relay_url))
        return bound_port

    async def stop(self) -> None:
        self._running = False
        await self.proactive.stop()
        if self._relay_task:
            self._relay_task.cancel()
            try:
                await self._relay_task
            except asyncio.CancelledError:
                pass
            self._relay_task = None
        if self._mdns:
            self._mdns.stop()
            self._mdns = None
        try:
            self.input_ctrl._uinput.close()
        except Exception:
            pass
        self._io_pool.shutdown(wait=False)
        self._input_pool.shutdown(wait=False)
        if self._local_plain_ui is not None:
            await self._local_plain_ui.stop()
        await self._http_ws.stop()
        self.audit.record("daemon_stopped")

    async def _broadcast_proactive_alert(self, alert: ProactiveAlert) -> None:
        payload = {"type": "proactive_alert", "alert": alert.to_dict()}
        for conn, sess in list(self._local_sessions.items()):
            if conn.closed:
                self._local_sessions.pop(conn, None)
                continue
            try:
                await conn.send_json(sess.encrypt_json(payload))
            except Exception:
                self._local_sessions.pop(conn, None)
        if self._relay_conn and not self._relay_conn.closed:
            for peer_id, sess in list(self._relay_sessions.items()):
                try:
                    await self._relay_conn.send_json(
                        {
                            "relay": "forward",
                            "to": peer_id,
                            "from": self.identity.device_id,
                            "payload": sess.encrypt_json(payload),
                        }
                    )
                except Exception:
                    pass

    async def _handle_local_ws(self, conn: WebSocketConnection) -> None:
        session: E2EESession | None = None
        peer = conn.peer_address
        try:
            while True:
                msg = await conn.recv_json()
                response, session = await self._process_protocol_message(msg, session, peer)
                if session is not None:
                    self._local_sessions[conn] = session
                if response is not None:
                    await conn.send_json(response)
        except WebSocketClosed:
            pass
        except (AuthError, ReplayError, CryptoError) as exc:
            self.audit.record("ws_security_error", peer=peer, error=str(exc))
            if self.enable_proactive:
                asyncio.create_task(
                    self.proactive.emit_alert(
                        severity="warn",
                        category="security",
                        title="Blocked unauthorized bridge attempt",
                        message=f"Rejected connection from {peer}: {exc}",
                    )
                )
            try:
                await conn.send_json({"type": "error", "code": "security_error", "error": str(exc)})
            except Exception:
                pass
            await conn.close(4003, str(exc)[:100])
        except Exception as exc:
            log.exception("Unexpected WS error from %s: %s", peer, exc)
            await conn.close(1011, "Internal error")
        finally:
            self._local_sessions.pop(conn, None)

    async def _relay_loop(self) -> None:
        backoff = 1.0
        while self._running and self.relay_url:
            conn: WebSocketConnection | None = None
            try:
                conn = await ws_connect(self.relay_url)
                ts = int(time.time())
                reg_msg = b"PGB-RELAY-REG-V1|" + self.identity.device_id.encode("utf-8") + b"|" + str(ts).encode("utf-8")
                await conn.send_json(
                    {
                        "relay": "register",
                        "device_id": self.identity.device_id,
                        "ed25519_pub": self.identity.public_b64,
                        "ts": ts,
                        "sig": b64u_encode(self.identity.sign(reg_msg)),
                    }
                )
                reg_ack = await conn.recv_json()
                if not reg_ack.get("ok"):
                    raise AuthError(f"Relay registration failed: {reg_ack}")
                self._relay_conn = conn
                log.info("Connected to zero-knowledge relay %s", self.relay_url)
                self.audit.record("relay_connected", url=self.relay_url)
                backoff = 1.0

                while self._running:
                    envelope = await conn.recv_json()
                    if envelope.get("relay") != "forward":
                        continue
                    sender = str(envelope.get("from", ""))
                    payload = envelope.get("payload")
                    if not sender or not isinstance(payload, dict):
                        continue
                    session = self._relay_sessions.get(sender)
                    try:
                        resp, new_session = await self._process_protocol_message(
                            payload, session, f"relay:{sender}"
                        )
                        if new_session is not None:
                            self._relay_sessions[sender] = new_session
                        if resp is not None:
                            await conn.send_json(
                                {
                                    "relay": "forward",
                                    "to": sender,
                                    "from": self.identity.device_id,
                                    "payload": resp,
                                }
                            )
                    except (AuthError, ReplayError, CryptoError) as exc:
                        self._relay_sessions.pop(sender, None)
                        self.audit.record("relay_security_error", sender=sender, error=str(exc))
                        await conn.send_json(
                            {
                                "relay": "forward",
                                "to": sender,
                                "from": self.identity.device_id,
                                "payload": {"type": "error", "code": "security_error", "error": str(exc)},
                            }
                        )
            except asyncio.CancelledError:
                if conn is not None:
                    await conn.close()
                raise
            except Exception as exc:
                if conn is not None:
                    await conn.close()
                log.warning("Relay connection dropped (%s); retrying in %.1fs", exc, backoff)
                await asyncio.sleep(backoff)
                backoff = min(30.0, backoff * 2)

    async def _process_protocol_message(
        self,
        msg: dict[str, Any],
        session: E2EESession | None,
        peer: str,
    ) -> tuple[dict[str, Any] | None, E2EESession | None]:
        mtype = msg.get("type")

        if mtype == "pair_request":
            device, ack = self.trust_store.process_pair_request(self.identity, msg)
            self.audit.record(
                "device_paired",
                peer=peer,
                client_id=device.device_id,
                client_name=device.name,
                sas=device.sas,
            )
            return ack, session

        if mtype == "client_hello":
            server_hello, new_session = ServerHandshake.handle_client_hello(
                self.identity, self.trust_store, msg
            )
            self.audit.record(
                "session_established",
                peer=peer,
                client_id=new_session.peer_device_id,
                session_id=new_session.session_id,
            )
            return server_hello, new_session

        if mtype == "enc":
            if session is None:
                raise AuthError("Encrypted frame received before handshake")
            # Re-verify device hasn't been revoked mid-session
            dev = self.trust_store.get_device(session.peer_device_id)
            if dev is None:
                raise AuthError("Device has been revoked")
            session.scopes = dev.scopes

            plaintext = session.decrypt_json(msg)
            reply_plain = await self._dispatch_command(plaintext, session, peer)
            if plaintext.get("no_reply"):
                return None, session
            return session.encrypt_json(reply_plain), session

        raise CryptoError(f"Unsupported message type: {mtype}")

    async def _dispatch_command(
        self,
        req: dict[str, Any],
        session: E2EESession,
        peer: str,
    ) -> dict[str, Any]:
        req_id = req.get("id")
        cmd = str(req.get("cmd", ""))
        args = req.get("args") or {}

        if cmd not in CMD_TO_SCOPE:
            return {"id": req_id, "ok": False, "error": f"Unknown command: {cmd}"}

        required_scope = CMD_TO_SCOPE[cmd]
        if required_scope and required_scope not in session.scopes:
            self.audit.record(
                "command_denied",
                peer=peer,
                client_id=session.peer_device_id,
                cmd=cmd,
                missing_scope=required_scope,
            )
            return {
                "id": req_id,
                "ok": False,
                "error": f"Permission denied: device lacks '{required_scope}' scope",
            }

        # Avoid logging high-frequency mouse moves to keep audit log crisp
        if cmd != "input.mouse_move":
            self.audit.record("command", peer=peer, client_id=session.peer_device_id, cmd=cmd)

        # Route low-latency input events to a dedicated pool so slow LLM calls never block the cursor
        loop = asyncio.get_running_loop()
        pool = self._input_pool if cmd.startswith("input.") else self._io_pool
        result = await loop.run_in_executor(pool, self._execute_sync_command, cmd, args, session)
        return {"id": req_id, "cmd": cmd, **result}

    def _execute_sync_command(
        self, cmd: str, args: dict[str, Any], session: E2EESession
    ) -> dict[str, Any]:
        if cmd == "ping":
            return {"ok": True, "ts": int(time.time())}
        if cmd == "session_ready":
            return {
                "ok": True,
                "session_id": session.session_id,
                "laptop_id": self.identity.device_id,
                "laptop_name": self.identity.name,
                "scopes": session.scopes,
                "gemini_configured": bool(self.gemini.api_key),
                "claude_configured": bool(self.gemini.provider_status()["claude"]),
                "gemini_model": self.gemini.model,
                "claude_model": self.gemini.claude_model,
                "ai_providers": self.gemini.provider_status(),
                "input_backends": self.input_ctrl.backend_info(),
                "status": self.system_ctrl.get_status(),
            }
        if cmd == "gemini.ask":
            return self.gemini.ask(
                prompt=str(args.get("prompt", "")),
                session_key=session.peer_device_id,
                allowed_scopes=session.scopes,
                provider=args.get("provider"),
            )
        if cmd == "system.status":
            return {"ok": True, "status": self.system_ctrl.get_status()}
        if cmd == "system.volume":
            return self.system_ctrl.set_volume(int(args.get("percent", 50)))
        if cmd == "system.mute":
            return self.system_ctrl.toggle_mute()
        if cmd == "system.brightness":
            return self.system_ctrl.set_brightness(int(args.get("percent", 50)))
        if cmd == "system.lock":
            return self.system_ctrl.lock_screen()
        if cmd == "system.suspend":
            return self.system_ctrl.suspend()
        if cmd == "system.notify":
            return self.system_ctrl.notify(
                str(args.get("title", "Pixel 11")), str(args.get("body", ""))
            )
        if cmd == "system.open":
            return self.system_ctrl.open_target(str(args.get("target", "")))
        if cmd == "apps.list":
            return self.system_ctrl.list_installed_apps(str(args.get("query", "")))
        if cmd == "disk.analyze":
            return self.system_ctrl.analyze_disk_usage()
        if cmd == "screen.snapshot":
            return self.system_ctrl.capture_screenshot()
        if cmd == "proactive.alerts":
            return {"ok": True, "alerts": self.proactive.list_alerts()}
        if cmd == "proactive.rules":
            return {"ok": True, "rules": self.proactive.list_rules()}
        if cmd == "proactive.add_rule":
            rule = self.proactive.add_rule(
                name=str(args.get("name", "Custom watch")),
                kind=str(args.get("kind", "reminder")),
                params=dict(args.get("params") or {}),
            )
            return {"ok": True, "rule": rule.to_dict()}
        if cmd == "proactive.remove_rule":
            return {"ok": self.proactive.remove_rule(str(args.get("rule_id", "")))}
        if cmd == "proactive.dismiss":
            return {"ok": self.proactive.dismiss_alert(str(args.get("alert_id", "")))}
        if cmd == "proactive.brief":
            return self.proactive.daily_brief()
        if cmd == "proactive.check_now":
            # Run synchronous brief + return current alerts
            return {"ok": True, "alerts": self.proactive.list_alerts(), "brief": self.proactive.daily_brief()}
        if cmd == "config.get":
            return {"ok": True, **self.config_store.public_state(), "ai_providers": self.gemini.provider_status()}
        if cmd == "config.set":
            return {"ok": True, **self._apply_config_updates(dict(args))}
        if cmd == "voice.test":
            cfg = self.config_store.load()
            text = str(args.get("text") or f"Hello! I am {cfg['assistant_name']}, ready to help you.")
            used = speak_text(
                text,
                tts_engine=str(args.get("tts_engine") or cfg["tts_engine"]),
                tts_voice=str(args.get("tts_voice") or cfg["tts_voice"]),
                config_dir=self.config_dir,
                gcp_project_id=cfg.get("gcp_project_id", ""),
                monthly_budget_usd=float(cfg.get("monthly_budget_usd", 8.50)),
            )
            return {"ok": True, "engine_used": used}
        if cmd == "voice.history":
            return {
                "ok": True,
                "history": self.config_store.read_voice_history(),
                "episodes": self.brain_store.recent_episodes(limit=20, max_age_seconds=7 * 86400),
            }
        if cmd == "memory.episodes":
            return {
                "ok": True,
                "episodes": self.brain_store.recent_episodes(limit=25, max_age_seconds=7 * 86400),
            }
        if cmd == "devops.snapshot":
            return {"ok": True, **self.gemini.devops_ctrl.snapshot()}
        if cmd == "devops.action":
            dc = self.gemini.devops_ctrl
            action = str(args.get("action") or "")
            if action == "kill_port":
                return dc.kill_port(int(args.get("port", 0)))
            if action == "docker_restart":
                return dc.docker_restart(str(args.get("container", "")))
            if action == "docker_logs":
                return dc.docker_logs(str(args.get("container", "")), int(args.get("tail", 80)))
            if action == "systemd_restart":
                return dc.systemd_restart(str(args.get("service", "")), True)
            if action == "git_status":
                return dc.git_status_summary(str(args.get("repo_path", "")))
            return {"ok": False, "error": f"Unknown devops action: {action}"}
        if cmd == "graph.stats":
            return {"ok": True, **self.brain_store.graph_stats(limit=int(args.get("limit", 20)))}
        if cmd == "graph.upsert":
            return self.brain_store.graph_upsert_fact(
                subject=str(args.get("subject", "")),
                relation=str(args.get("relation", "")),
                target=str(args.get("target", "")),
                subject_type=str(args.get("subject_type", "entity")),
                target_type=str(args.get("target_type", "entity")),
            )
        if cmd == "rl.status":
            return {"ok": True, **self.brain_store.rl_summary()}
        if cmd == "rl.feedback":
            return self.brain_store.record_rl_feedback(
                reward=float(args.get("reward", 0.0)),
                user_text=str(args.get("user_text", "")),
                reply_text=str(args.get("reply_text", "")),
                tools=list(args.get("tools") or []),
                provider=str(args.get("provider", "")),
                note=str(args.get("note", "")),
            )
        if cmd == "harness.summary":
            return {
                "ok": True,
                **self.brain_store.harness_summary(),
                "memories": self.brain_store.recall(limit=25),
                "mcp": self.mcp_bridge.list_configured_servers(),
                "browsers": self.system_ctrl.list_browsers(),
            }
        if cmd == "media.control":
            return self.system_ctrl.media_control(str(args.get("action", "play-pause")))
        if cmd == "input.mouse_move":
            return self.input_ctrl.mouse_move(int(args.get("dx", 0)), int(args.get("dy", 0)))
        if cmd == "input.mouse_click":
            return self.input_ctrl.mouse_click(
                str(args.get("button", "left")), bool(args.get("double", False))
            )
        if cmd == "input.mouse_scroll":
            return self.input_ctrl.mouse_scroll(int(args.get("dy", 0)))
        if cmd == "input.type_text":
            return self.input_ctrl.type_text(str(args.get("text", "")))
        if cmd == "input.key_combo":
            return self.input_ctrl.key_combo(str(args.get("combo", "")))
        if cmd == "clipboard.get":
            return self.file_ctrl.clipboard_get()
        if cmd == "clipboard.set":
            return self.file_ctrl.clipboard_set(str(args.get("text", "")))
        if cmd == "files.list":
            return self.file_ctrl.list_dir(str(args.get("path", "")))
        if cmd == "files.search":
            return self.file_ctrl.search_files(
                str(args.get("query", "")), str(args.get("path", ""))
            )
        if cmd == "files.read_chunk":
            return self.file_ctrl.read_file_chunk(
                str(args.get("path", "")),
                int(args.get("offset", 0)),
                int(args.get("length", 262_144)),
            )
        if cmd == "files.write_chunk":
            return self.file_ctrl.write_file_chunk(
                str(args.get("path", "")),
                str(args.get("data_b64", "")),
                int(args.get("offset", 0)),
                bool(args.get("truncate", False)),
            )
        if cmd == "terminal.exec":
            return self.term_ctrl.run_command(
                command=str(args.get("command", "")),
                cwd=args.get("cwd"),
                timeout=float(args.get("timeout", 20.0)),
            )
        return {"ok": False, "error": f"Unhandled command: {cmd}"}
