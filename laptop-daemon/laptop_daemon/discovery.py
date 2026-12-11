"""LAN IP detection, optional mDNS advertisement, and pairing QR rendering."""

from __future__ import annotations

import socket
from typing import Any


def detect_lan_ip() -> str:
    """Return the primary local LAN IPv4 address (no packets actually transmitted)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("10.255.255.255", 1))
        ip = sock.getsockname()[0]
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass
    finally:
        sock.close()
    return "127.0.0.1"


class MDNSAdvertiser:
    """Optional mDNS advertiser (_geminibridge._tcp.local) if `zeroconf` is installed."""

    def __init__(self, name: str, device_id: str, port: int, ip: str | None = None):
        self.name = name
        self.device_id = device_id
        self.port = port
        self.ip = ip or detect_lan_ip()
        self._zc: Any = None
        self._info: Any = None

    def start(self) -> bool:
        try:
            from zeroconf import ServiceInfo, Zeroconf  # type: ignore

            self._zc = Zeroconf()
            service_type = "_geminibridge._tcp.local."
            safe_name = "".join(c if c.isalnum() or c == "-" else "-" for c in self.name)[:32]
            self._info = ServiceInfo(
                service_type,
                f"{safe_name}.{service_type}",
                addresses=[socket.inet_aton(self.ip)],
                port=self.port,
                properties={
                    b"v": b"1",
                    b"id": self.device_id.encode("utf-8"),
                    b"name": self.name.encode("utf-8"),
                },
            )
            self._zc.register_service(self._info)
            return True
        except Exception:
            return False

    def stop(self) -> None:
        if self._zc and self._info:
            try:
                self._zc.unregister_service(self._info)
                self._zc.close()
            except Exception:
                pass
            self._zc = None
            self._info = None


def render_ascii_qr(data: str) -> str | None:
    """Render an ASCII QR code in the terminal if `qrcode` is installed."""
    try:
        import io
        import qrcode  # type: ignore

        qr = qrcode.QRCode(border=1)
        qr.add_data(data)
        qr.make(fit=True)
        buf = io.StringIO()
        qr.print_ascii(out=buf, invert=True)
        return buf.getvalue()
    except Exception:
        return None


def render_svg_qr(data: str) -> str | None:
    """Render a crisp self-contained SVG QR code if `qrcode` is installed."""
    try:
        import qrcode  # type: ignore

        qr = qrcode.QRCode(
            version=None,
            error_correction=qrcode.constants.ERROR_CORRECT_M,
            box_size=1,
            border=3,
        )
        qr.add_data(data)
        qr.make(fit=True)
        matrix = qr.get_matrix()
        size = len(matrix)
        rects = []
        for y, row in enumerate(matrix):
            for x, cell in enumerate(row):
                if cell:
                    rects.append(f"M{x},{y}h1v1h-1z")
        path_d = "".join(rects)
        return (
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}" '
            f'shape-rendering="crispEdges" role="img" aria-label="Cyrus Link Pairing QR Code">'
            f'<rect width="{size}" height="{size}" fill="#ffffff"/>'
            f'<path d="{path_d}" fill="#0b0914"/>'
            f"</svg>"
        )
    except Exception:
        return None
