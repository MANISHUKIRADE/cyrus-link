"""
Local TLS 1.3 self-signed certificate generator for Pixel Gemini Bridge.

Ensures Pixel 11 Chrome gets a Secure Context (HTTPS/WSS) on local Wi-Fi so
WebCrypto (Ed25519/X25519/AES-GCM) and Voice Recognition work seamlessly.
"""

from __future__ import annotations

import datetime
import ipaddress
import os
import socket
import ssl
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .discovery import detect_lan_ip


def generate_local_tls_cert(
    cert_path: Path,
    key_path: Path,
    extra_ips: list[str] | None = None,
    extra_dns: list[str] | None = None,
    valid_days: int = 825,
) -> tuple[Path, Path]:
    """Generate an ECDSA P-256 self-signed TLS certificate with LAN + localhost SANs."""
    cert_path.parent.mkdir(parents=True, exist_ok=True)
    key_path.parent.mkdir(parents=True, exist_ok=True)

    priv_key = ec.generate_private_key(ec.SECP256R1())
    hostname = socket.gethostname()
    lan_ip = detect_lan_ip()

    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, f"Pixel Gemini Bridge ({hostname})"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Pixel Gemini Bridge Local"),
        ]
    )

    san_entries: list[x509.GeneralName] = [
        x509.DNSName("localhost"),
        x509.DNSName(hostname),
        x509.DNSName(f"{hostname}.local"),
        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        x509.IPAddress(ipaddress.ip_address("::1")),
    ]

    seen_ips = {"127.0.0.1", "::1"}
    for raw_ip in [lan_ip, *(extra_ips or [])]:
        if raw_ip and raw_ip not in seen_ips:
            try:
                san_entries.append(x509.IPAddress(ipaddress.ip_address(raw_ip)))
                seen_ips.add(raw_ip)
            except ValueError:
                pass

    seen_dns = {"localhost", hostname, f"{hostname}.local"}
    for dns in extra_dns or []:
        if dns and dns not in seen_dns:
            san_entries.append(x509.DNSName(dns))
            seen_dns.add(dns)

    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(priv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=valid_days))
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .sign(priv_key, hashes.SHA256())
    )

    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = priv_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    cert_path.write_bytes(cert_pem)
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, key_pem)
    finally:
        os.close(fd)
    os.chmod(key_path, 0o600)
    return cert_path, key_path


def load_or_create_ssl_context(
    config_dir: Path,
    cert_path: Path | None = None,
    key_path: Path | None = None,
    extra_ips: list[str] | None = None,
) -> tuple[ssl.SSLContext, Path, Path]:
    """Load an existing TLS cert/key or auto-generate one, returning a TLS 1.2+/1.3 SSLContext."""
    cpath = cert_path or (config_dir / "tls_cert.pem")
    kpath = key_path or (config_dir / "tls_key.pem")
    if not cpath.exists() or not kpath.exists():
        generate_local_tls_cert(cpath, kpath, extra_ips=extra_ips)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_alpn_protocols(["http/1.1"])
    ctx.load_cert_chain(str(cpath), str(kpath))
    return ctx, cpath, kpath


def cert_sha256_fingerprint(cert_path: Path) -> str | None:
    """Return the lowercase hex SHA-256 fingerprint of a PEM X.509 certificate's DER bytes."""
    if not cert_path.is_file():
        return None
    try:
        import base64
        import hashlib

        pem = cert_path.read_text(encoding="utf-8")
        lines = [
            line.strip()
            for line in pem.splitlines()
            if line.strip() and not line.startswith("-----")
        ]
        der = base64.b64decode("".join(lines))
        return hashlib.sha256(der).hexdigest()
    except Exception:
        return None


def load_env_file(env_path: Path) -> None:
    """Load KEY=VALUE lines from ~/.config/pixel-gemini-bridge/env without overriding existing env."""
    if not env_path.is_file():
        return
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key and val and key not in os.environ:
            os.environ[key] = val
