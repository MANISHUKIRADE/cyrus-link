"""Command-line interface for Pixel Gemini Bridge Laptop Daemon."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import signal
import ssl
import sys
from pathlib import Path

from .config_store import AssistantConfigStore
from .controllers import (
    ClipboardFileController,
    InputController,
    SystemController,
    TerminalController,
)
from .crypto import ALL_SCOPES, DeviceIdentity, TrustStore
from .discovery import detect_lan_ip, render_ascii_qr
from .gemini_agent import DEFAULT_CLAUDE_MODEL, DEFAULT_GEMINI_MODEL, GeminiLaptopAgent
from .hud_overlay import run_hud_overlay
from .mcp_bridge import McpBridge
from .memory_harness import CyrusBrainStore
from .proactive import ProactiveGuardian
from .server import BridgeDaemon
from .tls import generate_local_tls_cert, load_env_file, load_or_create_ssl_context
from .voice_sirius import DaemonAgentProxy, run_voice_loop

DEFAULT_CONFIG_DIR = Path.home() / ".config" / "pixel-gemini-bridge"
DEFAULT_WEB_PWA_DIR = Path(__file__).resolve().parents[2] / "web-pwa"


def _cmd_serve(args: argparse.Namespace) -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    cfg_dir = Path(args.config_dir)
    load_env_file(cfg_dir / "env")

    ssl_ctx = None
    if args.tls_cert and args.tls_key:
        ssl_ctx, _, _ = load_or_create_ssl_context(
            cfg_dir, cert_path=Path(args.tls_cert), key_path=Path(args.tls_key)
        )
    elif args.tls:
        extra_ips = [ip.strip() for ip in (args.san_ip or "").split(",") if ip.strip()]
        ssl_ctx, cpath, _ = load_or_create_ssl_context(cfg_dir, extra_ips=extra_ips)
        logging.info("TLS enabled using %s", cpath)

    static_dir = Path(args.web_dir) if args.web_dir else DEFAULT_WEB_PWA_DIR
    if not static_dir.exists():
        static_dir = None

    daemon = BridgeDaemon(
        config_dir=cfg_dir,
        host=args.host,
        port=args.port,
        relay_url=args.relay or os.environ.get("PGB_RELAY_URL"),
        static_dir=static_dir,
        gemini_model=args.model or os.environ.get("GEMINI_MODEL", DEFAULT_GEMINI_MODEL),
        claude_model=args.claude_model or os.environ.get("CLAUDE_MODEL", DEFAULT_CLAUDE_MODEL),
        ai_provider=args.provider or os.environ.get("AI_PROVIDER", "auto"),
        ssl_context=ssl_ctx,
        enable_mdns=not args.no_mdns,
    )

    async def runner() -> None:
        port = await daemon.start()
        lan_ip = detect_lan_ip()
        proto = "https" if ssl_ctx else "http"
        ws_proto = "wss" if ssl_ctx else "ws"
        ai_st = daemon.gemini.provider_status()
        print("=" * 64)
        print(f" Pixel Gemini Bridge Daemon Running")
        print(f" Laptop ID   : {daemon.identity.device_id}")
        print(f" Laptop Name : {daemon.identity.name}")
        if daemon.local_http_port:
            print(f" Laptop UI   : http://127.0.0.1:{daemon.local_http_port}/  (no cert warning!)")
        print(f" Pixel PWA   : {proto}://{lan_ip}:{port}/")
        print(f" Local E2E WS: {ws_proto}://{lan_ip}:{port}/ws")
        print(f" Internet    : {daemon.relay_url or 'Not set (pass --relay wss://... or use Tailscale)'}")
        print(f" Gemini API  : {'READY (' + ai_st['gemini_model'] + ')' if ai_st['gemini'] else 'not set'}")
        print(f" Claude API  : {'READY (' + ai_st['claude_model'] + ')' if ai_st['claude'] else 'not set'}")
        print(f" Default AI  : {ai_st['default']}")
        print(f" Pair Device : python3 -m laptop_daemon pair --port {port}{' --tls' if ssl_ctx else ''}")
        print("=" * 64)

        stop_evt = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, stop_evt.set)
            except NotImplementedError:
                pass
        await stop_evt.wait()
        await daemon.stop()

    asyncio.run(runner())


def _cmd_pair(args: argparse.Namespace) -> None:
    cfg = Path(args.config_dir)
    load_env_file(cfg / "env")
    ssl_ctx = None
    if args.tls or (cfg / "tls_cert.pem").exists():
        ssl_ctx, _, _ = load_or_create_ssl_context(cfg)
    daemon = BridgeDaemon(
        config_dir=cfg,
        port=args.port,
        relay_url=args.relay or os.environ.get("PGB_RELAY_URL"),
        ssl_context=ssl_ctx,
        enable_mdns=False,
    )
    scopes = args.scopes.split(",") if args.scopes else list(ALL_SCOPES)
    payload = daemon.create_pairing_payload(ttl_seconds=args.ttl, scopes=scopes)
    payload_json = json.dumps(payload, separators=(",", ":"))

    print("\nScan this QR code in the Pixel Gemini Bridge app (or paste the JSON in the Mobile PWA):\n")
    ascii_qr = render_ascii_qr(payload_json)
    if ascii_qr:
        print(ascii_qr)
    else:
        print("(Tip: `pip install qrcode` to display an ASCII QR code directly in your terminal)\n")
    print("Pairing Payload (valid for", args.ttl, "seconds, single-use):")
    print(payload_json)
    print()


def _cmd_chat(args: argparse.Namespace) -> None:
    cfg = Path(args.config_dir)
    load_env_file(cfg / "env")
    sys_ctrl = SystemController()
    guardian = ProactiveGuardian(cfg, sys_ctrl, notify_desktop=False)
    agent = GeminiLaptopAgent(
        system_ctrl=sys_ctrl,
        input_ctrl=InputController(),
        file_ctrl=ClipboardFileController(),
        term_ctrl=TerminalController(),
        model=args.model,
        claude_model=args.claude_model,
        default_provider=args.provider,
        proactive_guardian=guardian,
        config_store=AssistantConfigStore(cfg),
        brain_store=CyrusBrainStore(cfg),
        mcp_bridge=McpBridge(cfg),
    )
    active_provider = args.provider or "auto"
    st = agent.provider_status()
    print(
        f"Smart Laptop Assistant — Gemini: {'ON' if st['gemini'] else 'OFF'} | "
        f"Claude: {'ON' if st['claude'] else 'OFF'} | Active: {agent.resolve_provider(active_provider)}"
    )
    print("Tip: type '/gemini', '/claude', or '/auto' to switch models anytime, or 'exit' to quit.\n")
    if args.prompt:
        res = agent.ask(" ".join(args.prompt), session_key="local-cli", provider=active_provider)
        print(res["reply"])
        return
    while True:
        try:
            line = input(f"You [{agent.resolve_provider(active_provider)}] > ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not line or line.lower() in ("exit", "quit"):
            break
        if line.lower() in ("/gemini", "/claude", "/auto"):
            active_provider = line.lower().lstrip("/")
            print(f"Switched provider to: {agent.resolve_provider(active_provider)}\n")
            continue
        res = agent.ask(line, session_key="local-cli", provider=active_provider)
        for act in res.get("tool_actions", []):
            print(f"  [tool] {act['tool']}({act['args']}) -> ok={act['result'].get('ok')}")
        label = res.get("provider", "ai").capitalize()
        print(f"{label} > {res['reply']}\n")


def _cmd_devices(args: argparse.Namespace) -> None:
    store = TrustStore(Path(args.config_dir) / "paired_devices.json")
    if args.action == "list":
        devs = store.list_devices()
        if not devs:
            print("No paired devices.")
            return
        for d in devs:
            print(f"- {d.device_id}  name={d.name!r}  sas={d.sas}  scopes={','.join(d.scopes)}")
    elif args.action == "revoke":
        if not args.device_id:
            print("Error: specify --device-id to revoke", file=sys.stderr)
            sys.exit(1)
        ok = store.revoke_device(args.device_id)
        print("Revoked." if ok else "Device ID not found.")


def _cmd_status(args: argparse.Namespace) -> None:
    cfg = Path(args.config_dir)
    load_env_file(cfg / "env")
    ident = DeviceIdentity.load_or_create(cfg / "identity.json")
    store = TrustStore(cfg / "paired_devices.json")
    sys_ctrl = SystemController()
    in_ctrl = InputController()
    info = {
        "laptop_id": ident.device_id,
        "laptop_name": ident.name,
        "ed25519_public_key": ident.public_b64,
        "lan_ip": detect_lan_ip(),
        "paired_devices": len(store.list_devices()),
        "gemini_api_key_set": bool(os.environ.get("GEMINI_API_KEY")),
        "anthropic_api_key_set": bool(os.environ.get("ANTHROPIC_API_KEY")),
        "input_backends": in_ctrl.backend_info(),
        "system": sys_ctrl.get_status(),
    }
    print(json.dumps(info, indent=2))


def _cmd_listen(args: argparse.Namespace) -> None:
    cfg = Path(args.config_dir)
    load_env_file(cfg / "env")
    sys_ctrl = SystemController()
    store = AssistantConfigStore(cfg)
    saved = store.load()

    def _fallback_agent() -> GeminiLaptopAgent:
        guardian = ProactiveGuardian(cfg, sys_ctrl, notify_desktop=True)
        return GeminiLaptopAgent(
            system_ctrl=sys_ctrl,
            input_ctrl=InputController(),
            file_ctrl=ClipboardFileController(),
            term_ctrl=TerminalController(),
            model=args.model or saved.get("gemini_model"),
            claude_model=args.claude_model or saved.get("claude_model"),
            default_provider=args.provider or saved.get("ai_provider"),
            proactive_guardian=guardian,
            config_store=store,
            brain_store=CyrusBrainStore(cfg),
            mcp_bridge=McpBridge(cfg),
        )

    agent = DaemonAgentProxy(
        config_dir=cfg,
        fallback_factory=_fallback_agent,
        default_provider=args.provider or saved.get("ai_provider") or "claude",
        model=args.model or saved.get("gemini_model") or "",
        claude_model=args.claude_model or saved.get("claude_model") or "",
    )
    run_voice_loop(
        agent=agent,
        system_ctrl=sys_ctrl,
        config_store=store,
        wake_word=args.wake_word,
        once=args.once,
        seconds=args.seconds,
        whisper_model=args.whisper_model,
        speak=not args.no_speak,
        provider=args.provider,
    )


def _cmd_ui(args: argparse.Namespace) -> None:
    url = f"http://127.0.0.1:{args.port}/"
    print(f"Opening Assistant Settings & Control UI: {url}")
    SystemController().open_target(url)


def _cmd_hud(args: argparse.Namespace) -> None:
    run_hud_overlay(demo=args.demo)


def _cmd_brief(args: argparse.Namespace) -> None:
    cfg = Path(args.config_dir)
    guardian = ProactiveGuardian(cfg, SystemController(), notify_desktop=False)
    print(json.dumps(guardian.daily_brief(), indent=2))


def _cmd_init_tls(args: argparse.Namespace) -> None:
    cfg = Path(args.config_dir)
    extra_ips = [ip.strip() for ip in (args.san_ip or "").split(",") if ip.strip()]
    cert_p, key_p = generate_local_tls_cert(
        cfg / "tls_cert.pem", cfg / "tls_key.pem", extra_ips=extra_ips
    )
    print(f"Generated local TLS certificate:\n  Cert: {cert_p}\n  Key : {key_p}")
    print("Start daemon with HTTPS/WSS using: python3 -m laptop_daemon serve --tls")


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="pixel-gemini-bridge")
    parser.add_argument("--config-dir", default=str(DEFAULT_CONFIG_DIR))
    sub = parser.add_subparsers(dest="command", required=True)

    p_serve = sub.add_parser("serve", help="Run the E2EE laptop daemon & local PWA")
    p_serve.add_argument("--host", default="0.0.0.0")
    p_serve.add_argument("--port", type=int, default=8765)
    p_serve.add_argument("--relay", default=None, help="Zero-knowledge relay ws:// or wss:// URL")
    p_serve.add_argument("--web-dir", default=None, help="Path to web-pwa directory")
    p_serve.add_argument("--model", default=None, help="Gemini model name")
    p_serve.add_argument("--claude-model", default=None, help="Claude model name")
    p_serve.add_argument("--provider", choices=["auto", "gemini", "claude"], default=None)
    p_serve.add_argument("--tls", action="store_true", help="Enable HTTPS/WSS with auto-generated local cert")
    p_serve.add_argument("--san-ip", default=None, help="Extra SAN IPs (comma-separated, e.g. Tailscale IP)")
    p_serve.add_argument("--tls-cert", default=None)
    p_serve.add_argument("--tls-key", default=None)
    p_serve.add_argument("--no-mdns", action="store_true")
    p_serve.set_defaults(func=_cmd_serve)

    p_tls = sub.add_parser("init-tls", help="Generate/refresh local HTTPS/WSS TLS certificate")
    p_tls.add_argument("--san-ip", default=None, help="Extra SAN IPs (comma-separated, e.g. Tailscale IP)")
    p_tls.set_defaults(func=_cmd_init_tls)

    p_pair = sub.add_parser("pair", help="Generate a 120s single-use QR pairing payload")
    p_pair.add_argument("--port", type=int, default=8765)
    p_pair.add_argument("--relay", default=None)
    p_pair.add_argument("--tls", action="store_true", help="Emit wss:// local_url")
    p_pair.add_argument("--ttl", type=int, default=120)
    p_pair.add_argument("--scopes", default=None, help="Comma-separated scopes")
    p_pair.set_defaults(func=_cmd_pair)

    p_chat = sub.add_parser("chat", help="Local Cyrus (Gemini/Claude) Smart Assistant CLI")
    p_chat.add_argument("--model", default=None, help="Gemini model")
    p_chat.add_argument("--claude-model", default=None, help="Claude model")
    p_chat.add_argument("--provider", choices=["auto", "gemini", "claude"], default="auto")
    p_chat.add_argument("prompt", nargs="*")
    p_chat.set_defaults(func=_cmd_chat)

    p_listen = sub.add_parser("listen", help="Voice assistant (wake-word or Push-to-Talk)")
    p_listen.add_argument("--wake-word", default=None, help="Override wake phrase (else uses Settings UI)")
    p_listen.add_argument("--once", action="store_true", help="Push-to-talk single command mode (for Super+Space)")
    p_listen.add_argument("--seconds", type=float, default=5.0, help="Recording length per command")
    p_listen.add_argument("--whisper-model", default=None, help="Local Whisper STT model")
    p_listen.add_argument("--no-speak", action="store_true", help="Disable spoken TTS replies")
    p_listen.add_argument("--model", default=None)
    p_listen.add_argument("--claude-model", default=None)
    p_listen.add_argument("--provider", choices=["auto", "gemini", "claude"], default=None)
    p_listen.set_defaults(func=_cmd_listen)

    p_ui = sub.add_parser("ui", help="Open the Assistant Settings & Voice UI in browser")
    p_ui.add_argument("--port", type=int, default=8764)
    p_ui.set_defaults(func=_cmd_ui)

    p_hud = sub.add_parser("hud", help="Run the high-tech floating desktop HUD overlay")
    p_hud.add_argument("--demo", action="store_true", help="Show a quick animated preview on launch")
    p_hud.set_defaults(func=_cmd_hud)

    p_brief = sub.add_parser("brief", help="Show proactive laptop health & disk brief")
    p_brief.set_defaults(func=_cmd_brief)

    p_dev = sub.add_parser("devices", help="List or revoke paired Pixel devices")
    p_dev.add_argument("action", choices=["list", "revoke"])
    p_dev.add_argument("--device-id", default=None)
    p_dev.set_defaults(func=_cmd_devices)

    p_st = sub.add_parser("status", help="Show identity, capabilities, and system telemetry")
    p_st.set_defaults(func=_cmd_status)

    args = parser.parse_args(argv)
    args.func(args)
