"""
Lightweight zero-dependency asyncio HTTP + RFC 6455 WebSocket server & client.

Supports:
- Static HTTP file serving (for web-pwa) and JSON HTTP endpoints (/health)
- Full RFC 6455 WebSocket framing (text/binary/ping/pong/close, masked client frames, up to 16MB)
- Optional TLS (WSS/HTTPS) via ssl.SSLContext
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import inspect
import json
import mimetypes
import os
import secrets
import ssl
import struct
from pathlib import Path
from typing import Any, Awaitable, Callable
from urllib.parse import urlparse

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
MAX_FRAME_BYTES = 16 * 1024 * 1024  # 16 MiB


class WebSocketClosed(Exception):
    """Raised when a WebSocket peer closes the connection."""


class WebSocketConnection:
    """Asyncio RFC 6455 WebSocket wrapper for both server and client sides."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        is_client: bool = False,
        path: str = "/ws",
        headers: dict[str, str] | None = None,
    ):
        self.reader = reader
        self.writer = writer
        self.is_client = is_client
        self.path = path
        self.headers = headers or {}
        self.closed = False
        self._send_lock = asyncio.Lock()

    @property
    def peer_address(self) -> str:
        info = self.writer.get_extra_info("peername")
        if not info:
            return "unknown"
        return f"{info[0]}:{info[1]}"

    async def send_text(self, text: str) -> None:
        await self._send_frame(0x1, text.encode("utf-8"))

    async def send_json(self, obj: dict[str, Any]) -> None:
        await self.send_text(json.dumps(obj, separators=(",", ":")))

    async def send_pong(self, payload: bytes = b"") -> None:
        await self._send_frame(0xA, payload)

    async def close(self, code: int = 1000, reason: str = "") -> None:
        if self.closed:
            return
        self.closed = True
        try:
            payload = struct.pack(">H", code) + reason.encode("utf-8")[:120]
            await self._send_frame(0x8, payload)
        except Exception:
            pass
        try:
            self.writer.close()
            await self.writer.wait_closed()
        except Exception:
            pass

    async def _send_frame(self, opcode: int, payload: bytes) -> None:
        async with self._send_lock:
            header = bytearray()
            header.append(0x80 | (opcode & 0x0F))
            length = len(payload)
            mask_bit = 0x80 if self.is_client else 0x00
            if length < 126:
                header.append(mask_bit | length)
            elif length < 65536:
                header.append(mask_bit | 126)
                header.extend(struct.pack(">H", length))
            else:
                header.append(mask_bit | 127)
                header.extend(struct.pack(">Q", length))

            if self.is_client:
                mask = secrets.token_bytes(4)
                header.extend(mask)
                masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
                self.writer.write(bytes(header) + masked)
            else:
                self.writer.write(bytes(header) + payload)
            await self.writer.drain()

    async def recv_text(self) -> str:
        fragments: list[bytes] = []
        while True:
            try:
                head = await self.reader.readexactly(2)
            except (asyncio.IncompleteReadError, ConnectionError) as exc:
                self.closed = True
                raise WebSocketClosed("EOF") from exc

            b1, b2 = head[0], head[1]
            fin = bool(b1 & 0x80)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F

            if length == 126:
                length = struct.unpack(">H", await self.reader.readexactly(2))[0]
            elif length == 127:
                length = struct.unpack(">Q", await self.reader.readexactly(8))[0]

            if length > MAX_FRAME_BYTES:
                await self.close(1009, "Message too big")
                raise WebSocketClosed("Message too big")

            mask = await self.reader.readexactly(4) if masked else b""
            payload = await self.reader.readexactly(length) if length else b""
            if masked and payload:
                payload = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))

            if opcode == 0x8:  # Close
                self.closed = True
                raise WebSocketClosed("Peer closed")
            if opcode == 0x9:  # Ping
                await self.send_pong(payload)
                continue
            if opcode == 0xA:  # Pong
                continue
            if opcode in (0x0, 0x1, 0x2):
                fragments.append(payload)
                if fin:
                    return b"".join(fragments).decode("utf-8")

    async def recv_json(self) -> dict[str, Any]:
        raw = await self.recv_text()
        return json.loads(raw)


async def ws_connect(
    url: str,
    ssl_context: ssl.SSLContext | None = None,
    extra_headers: dict[str, str] | None = None,
) -> WebSocketConnection:
    """Connect to a ws:// or wss:// server."""
    parsed = urlparse(url)
    use_ssl = parsed.scheme == "wss"
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if use_ssl else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    ctx = ssl_context if use_ssl else None
    if use_ssl and ctx is None:
        ctx = ssl.create_default_context()

    reader, writer = await asyncio.open_connection(host, port, ssl=ctx)
    ws_key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
    req_lines = [
        f"GET {path} HTTP/1.1",
        f"Host: {host}:{port}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {ws_key}",
        "Sec-WebSocket-Version: 13",
    ]
    if extra_headers:
        for k, v in extra_headers.items():
            req_lines.append(f"{k}: {v}")
    req_lines.append("")
    req_lines.append("")
    writer.write("\r\n".join(req_lines).encode("ascii"))
    await writer.drain()

    status_line = (await reader.readline()).decode("ascii", errors="replace").strip()
    if "101" not in status_line:
        writer.close()
        raise ConnectionError(f"WebSocket upgrade failed: {status_line}")

    resp_headers: dict[str, str] = {}
    while True:
        line = (await reader.readline()).decode("ascii", errors="replace").strip()
        if not line:
            break
        if ":" in line:
            k, v = line.split(":", 1)
            resp_headers[k.strip().lower()] = v.strip()

    expected_accept = base64.b64encode(
        hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()
    ).decode("ascii")
    if resp_headers.get("sec-websocket-accept") != expected_accept:
        writer.close()
        raise ConnectionError("Invalid Sec-WebSocket-Accept from server")

    return WebSocketConnection(reader, writer, is_client=True, path=path, headers=resp_headers)


class HTTPWebSocketServer:
    """Minimal HTTP static + JSON + WebSocket asyncio server."""

    def __init__(
        self,
        host: str,
        port: int,
        ws_handler: Callable[[WebSocketConnection], Awaitable[None]],
        static_dir: Path | None = None,
        http_handler: Callable[..., tuple[int, str, bytes] | None] | None = None,
        ssl_context: ssl.SSLContext | None = None,
    ):
        self.host = host
        self.port = port
        self.ws_handler = ws_handler
        self.static_dir = static_dir.resolve() if static_dir else None
        self.http_handler = http_handler
        self._http_handler_arity = 0
        if http_handler is not None:
            try:
                params = inspect.signature(http_handler).parameters.values()
                if any(p.kind == p.VAR_POSITIONAL for p in params):
                    self._http_handler_arity = 5
                else:
                    self._http_handler_arity = sum(
                        1 for p in params if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)
                    )
            except (TypeError, ValueError):
                self._http_handler_arity = 2
        self.ssl_context = ssl_context
        self._server: asyncio.AbstractServer | None = None
        self._connections: set[WebSocketConnection] = set()

    async def start(self) -> int:
        self._server = await asyncio.start_server(
            self._handle_client,
            self.host,
            self.port,
            ssl=self.ssl_context,
        )
        sockets = self._server.sockets or []
        if sockets:
            self.port = sockets[0].getsockname()[1]
        return self.port

    async def stop(self) -> None:
        for conn in list(self._connections):
            await conn.close()
        self._connections.clear()
        if self._server:
            self._server.close()
            try:
                await asyncio.wait_for(self._server.wait_closed(), timeout=2.0)
            except asyncio.TimeoutError:
                pass
            self._server = None

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            req_line = await asyncio.wait_for(reader.readline(), timeout=15)
            if not req_line:
                writer.close()
                return
            parts = req_line.decode("ascii", errors="replace").strip().split(" ")
            if len(parts) < 2:
                writer.close()
                return
            method, raw_path = parts[0], parts[1]
            headers: dict[str, str] = {}
            while True:
                line = await asyncio.wait_for(reader.readline(), timeout=15)
                if not line or line in (b"\r\n", b"\n"):
                    break
                decoded = line.decode("ascii", errors="replace").strip()
                if ":" in decoded:
                    k, v = decoded.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            if headers.get("upgrade", "").lower() == "websocket":
                ws_key = headers.get("sec-websocket-key", "")
                if not ws_key:
                    await self._write_http(writer, 400, "text/plain", b"Missing Sec-WebSocket-Key")
                    return
                accept = base64.b64encode(
                    hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()
                ).decode("ascii")
                resp = (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                )
                writer.write(resp.encode("ascii"))
                await writer.drain()
                conn = WebSocketConnection(
                    reader, writer, is_client=False, path=raw_path, headers=headers
                )
                self._connections.add(conn)
                try:
                    await self.ws_handler(conn)
                finally:
                    self._connections.discard(conn)
                    await conn.close()
                return

            path_only = raw_path.split("?", 1)[0]
            content_len = int(headers.get("content-length", "0") or "0")
            body_bytes = b""
            if content_len > 0:
                if content_len > 1024 * 1024:
                    await self._write_http(writer, 400, "text/plain", b"Payload too large")
                    return
                body_bytes = await asyncio.wait_for(reader.readexactly(content_len), timeout=15)

            peer_info = writer.get_extra_info("peername")
            peer_ip = str(peer_info[0]) if peer_info else ""

            if self.http_handler:
                arity = self._http_handler_arity
                if arity >= 5:
                    handled = self.http_handler(method, path_only, body_bytes, peer_ip, headers)
                elif arity == 4:
                    handled = self.http_handler(method, path_only, body_bytes, peer_ip)
                else:
                    handled = self.http_handler(method, path_only)
                # Handlers may return a coroutine so slow work never blocks the event loop.
                if inspect.isawaitable(handled):
                    handled = await handled
                if handled is not None:
                    status, ctype, body = handled
                    await self._write_http(writer, status, ctype, body)
                    return

            if method in ("GET", "HEAD") and self.static_dir:
                rel = "index.html" if path_only in ("/", "") else path_only.lstrip("/")
                target = (self.static_dir / rel).resolve()
                if (
                    str(target).startswith(str(self.static_dir))
                    and target.is_file()
                ):
                    ctype, _ = mimetypes.guess_type(str(target))
                    data = target.read_bytes()
                    await self._write_http(
                        writer,
                        200,
                        ctype or "application/octet-stream",
                        data,
                        head_only=(method == "HEAD"),
                    )
                    return

            await self._write_http(writer, 404, "text/plain", b"Not Found")
        except Exception:
            try:
                writer.close()
            except Exception:
                pass

    async def _write_http(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        content_type: str,
        body: bytes,
        head_only: bool = False,
    ) -> None:
        reason = {
            200: "OK",
            400: "Bad Request",
            403: "Forbidden",
            404: "Not Found",
            500: "Internal Server Error",
        }.get(
            status, "OK"
        )
        headers = (
            f"HTTP/1.1 {status} {reason}\r\n"
            f"Content-Type: {content_type}\r\n"
            f"Content-Length: {len(body)}\r\n"
            "Cache-Control: no-store\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "Connection: close\r\n\r\n"
        )
        writer.write(headers.encode("ascii") if head_only else headers.encode("ascii") + body)
        await writer.drain()
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
