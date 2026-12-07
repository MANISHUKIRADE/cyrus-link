"""
Zero-Knowledge Internet Relay Server for Pixel Gemini Bridge.

Allows your Pixel 11 to control your Linux laptop from ANYWHERE over the internet
without port-forwarding or exposing your home IP.

Security properties:
- Devices authenticate registration using Ed25519 signatures (prevents device_id hijacking)
- Relay ONLY routes opaque envelopes `{relay: "forward", to, from, payload}`
- All command traffic is PGB-E2EE-v1 encrypted (X25519 + HKDF-SHA256 + AES-256-GCM);
  even a compromised relay server CANNOT read, forge, or replay commands!
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import signal
import sys
import time
from pathlib import Path
from typing import Any

# Reuse the lightweight crypto & WS primitives from laptop-daemon
REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "laptop-daemon"))

from laptop_daemon.crypto import AuthError, DeviceIdentity, b64u_decode, derive_device_id  # noqa: E402
from laptop_daemon.ws_lite import HTTPWebSocketServer, WebSocketClosed, WebSocketConnection  # noqa: E402

log = logging.getLogger("pgb_relay")


class ZeroKnowledgeRelay:
    """Routes authenticated device_id connections without ever seeing plaintext."""

    def __init__(self, host: str = "0.0.0.0", port: int = 8766):
        self.host = host
        self.port = port
        self._peers: dict[str, WebSocketConnection] = {}
        self._server = HTTPWebSocketServer(
            host=host,
            port=port,
            ws_handler=self._handle_ws,
            http_handler=self._handle_http,
        )

    def _handle_http(self, method: str, path: str) -> tuple[int, str, bytes] | None:
        if method == "GET" and path == "/health":
            body = json.dumps(
                {"ok": True, "service": "pgb-zero-knowledge-relay", "online_peers": len(self._peers)}
            ).encode("utf-8")
            return 200, "application/json", body
        return None

    async def start(self) -> int:
        self.port = await self._server.start()
        return self.port

    async def stop(self) -> None:
        for conn in list(self._peers.values()):
            await conn.close()
        self._peers.clear()
        await self._server.stop()

    async def _handle_ws(self, conn: WebSocketConnection) -> None:
        device_id: str | None = None
        try:
            reg = await asyncio.wait_for(conn.recv_json(), timeout=15)
            if reg.get("relay") != "register":
                await conn.send_json({"ok": False, "error": "First message must be relay:register"})
                await conn.close(4001, "Registration required")
                return

            claimed_id = str(reg.get("device_id", ""))
            pub_raw = b64u_decode(str(reg.get("ed25519_pub", "")))
            ts = int(reg.get("ts", 0))
            sig = b64u_decode(str(reg.get("sig", "")))

            if abs(int(time.time()) - ts) > 300:
                raise AuthError("Registration timestamp skew too large")
            if derive_device_id(pub_raw) != claimed_id:
                raise AuthError("device_id does not match Ed25519 public key")

            signed = b"PGB-RELAY-REG-V1|" + claimed_id.encode("utf-8") + b"|" + str(ts).encode("utf-8")
            DeviceIdentity.verify(pub_raw, sig, signed)

            old = self._peers.get(claimed_id)
            if old and old is not conn:
                await old.close(4000, "Replaced by newer connection")

            device_id = claimed_id
            self._peers[device_id] = conn
            await conn.send_json({"ok": True, "registered": device_id})
            log.info("Registered peer %s", device_id)

            while True:
                msg = await conn.recv_json()
                if msg.get("relay") == "ping":
                    await conn.send_json({"relay": "pong", "ts": int(time.time())})
                    continue
                if msg.get("relay") != "forward":
                    continue
                target = str(msg.get("to", ""))
                payload = msg.get("payload")
                if not target or not isinstance(payload, dict):
                    continue
                dest = self._peers.get(target)
                if dest is None or dest.closed:
                    await conn.send_json(
                        {"relay": "error", "code": "peer_offline", "to": target}
                    )
                    continue
                # Enforce authenticated `from` so peers cannot spoof sender IDs
                await dest.send_json(
                    {
                        "relay": "forward",
                        "to": target,
                        "from": device_id,
                        "payload": payload,
                    }
                )
        except WebSocketClosed:
            pass
        except (AuthError, ValueError, KeyError) as exc:
            try:
                await conn.send_json({"ok": False, "error": str(exc)})
            except Exception:
                pass
            await conn.close(4003, str(exc)[:100])
        except Exception as exc:
            log.exception("Relay error for %s: %s", device_id, exc)
            await conn.close(1011, "Internal relay error")
        finally:
            if device_id and self._peers.get(device_id) is conn:
                del self._peers[device_id]
                log.info("Disconnected peer %s", device_id)


def main() -> None:
    parser = argparse.ArgumentParser(prog="pgb-relay")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8766)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

    relay = ZeroKnowledgeRelay(host=args.host, port=args.port)

    async def runner() -> None:
        port = await relay.start()
        print(f"Pixel Gemini Bridge Zero-Knowledge Relay listening on ws://{args.host}:{port}/ws")
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for s in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(s, stop.set)
            except NotImplementedError:
                pass
        await stop.wait()
        await relay.stop()

    asyncio.run(runner())


if __name__ == "__main__":
    main()
