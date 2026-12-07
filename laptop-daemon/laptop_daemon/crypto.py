"""
PGB-E2EE-v1 cryptographic engine for Pixel Gemini Bridge.

Provides:
- Self-certifying Ed25519 device identities
- Out-of-band QR pairing with 120s single-use tokens and 6-digit SAS verification
- Authenticated ephemeral X25519 ECDH handshake (Forward Secrecy + Mutual Auth)
- HKDF-SHA256 directional key derivation bound to handshake transcript hash
- AES-256-GCM authenticated encryption with monotonic counter nonces, AAD, and replay protection
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PROTOCOL_VERSION = 1
ALL_SCOPES = ["gemini", "system", "media", "input", "clipboard", "files", "shell"]
MAX_REKEY_MESSAGES = 50_000


class CryptoError(Exception):
    """Base error for cryptographic or protocol validation failures."""


class AuthError(CryptoError):
    """Raised when identity verification, pairing, or authorization fails."""


class ReplayError(CryptoError):
    """Raised when a replayed or out-of-order frame is detected."""


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(data: str) -> bytes:
    pad = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode(data + pad)


def derive_device_id(ed25519_pub_raw: bytes) -> str:
    if len(ed25519_pub_raw) != 32:
        raise CryptoError("Ed25519 public key must be 32 raw bytes")
    return hashlib.sha256(ed25519_pub_raw).digest()[:16].hex()


def compute_sas(laptop_pub_raw: bytes, client_pub_raw: bytes) -> str:
    """Compute a 6-digit Short Authentication String (XXX-XXX) from both identity keys."""
    digest = hashlib.sha256(b"PGB-SAS-V1|" + laptop_pub_raw + client_pub_raw).digest()
    code = struct.unpack(">I", digest[:4])[0] % 1_000_000
    return f"{code // 1000:03d}-{code % 1000:03d}"


def hkdf_derive_session_material(shared_secret: bytes, transcript_hash: bytes) -> dict[str, Any]:
    """Derive directional AES-256-GCM keys, nonce prefixes, and session ID via HKDF-SHA256."""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=80,
        salt=transcript_hash,
        info=b"PGB-E2EE-V1-KEYS",
    )
    okm = hkdf.derive(shared_secret)
    return {
        "c2s_key": okm[0:32],
        "s2c_key": okm[32:64],
        "c2s_nonce_prefix": okm[64:68],
        "s2c_nonce_prefix": okm[68:72],
        "session_id": okm[72:80].hex(),
    }


def compute_handshake_transcript_hash(
    client_id: str,
    laptop_id: str,
    c_eph_pub_raw: bytes,
    c_nonce: bytes,
    s_eph_pub_raw: bytes,
    s_nonce: bytes,
) -> bytes:
    transcript = (
        b"PGB-HS-V1|"
        + client_id.encode("utf-8")
        + b"|"
        + laptop_id.encode("utf-8")
        + b"|"
        + c_eph_pub_raw
        + c_nonce
        + s_eph_pub_raw
        + s_nonce
    )
    return hashlib.sha256(transcript).digest()


class DeviceIdentity:
    """Long-term Ed25519 identity for a Laptop or Pixel client."""

    def __init__(self, private_key: Ed25519PrivateKey, name: str = ""):
        self._private_key = private_key
        self._public_key = private_key.public_key()
        self.public_bytes = self._public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.device_id = derive_device_id(self.public_bytes)
        self.name = name or os.uname().nodename

    @property
    def public_b64(self) -> str:
        return b64u_encode(self.public_bytes)

    @property
    def private_bytes(self) -> bytes:
        return self._private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )

    def sign(self, message: bytes) -> bytes:
        return self._private_key.sign(message)

    @staticmethod
    def verify(public_bytes: bytes, signature: bytes, message: bytes) -> None:
        try:
            pub = Ed25519PublicKey.from_public_bytes(public_bytes)
            pub.verify(signature, message)
        except (ValueError, InvalidSignature) as exc:
            raise AuthError("Invalid Ed25519 signature") from exc

    @classmethod
    def generate(cls, name: str = "") -> "DeviceIdentity":
        return cls(Ed25519PrivateKey.generate(), name=name)

    @classmethod
    def from_raw_private_bytes(cls, raw: bytes, name: str = "") -> "DeviceIdentity":
        return cls(Ed25519PrivateKey.from_private_bytes(raw), name=name)

    @classmethod
    def load_or_create(cls, path: Path, name: str = "") -> "DeviceIdentity":
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8"))
            raw_priv = b64u_decode(data["private_key"])
            return cls.from_raw_private_bytes(raw_priv, name=data.get("name") or name)
        ident = cls.generate(name=name)
        payload = {
            "v": PROTOCOL_VERSION,
            "name": ident.name,
            "device_id": ident.device_id,
            "public_key": ident.public_b64,
            "private_key": b64u_encode(ident.private_bytes),
        }
        tmp_path = path.with_suffix(".tmp")
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, json.dumps(payload, indent=2).encode("utf-8"))
        finally:
            os.close(fd)
        os.replace(tmp_path, path)
        os.chmod(path, 0o600)
        return ident


@dataclass
class PairedDevice:
    device_id: str
    name: str
    ed25519_pub_b64: str
    scopes: list[str] = field(default_factory=lambda: list(ALL_SCOPES))
    paired_at: int = field(default_factory=lambda: int(time.time()))
    sas: str = ""

    @property
    def public_bytes(self) -> bytes:
        return b64u_decode(self.ed25519_pub_b64)

    def to_dict(self) -> dict[str, Any]:
        return {
            "device_id": self.device_id,
            "name": self.name,
            "ed25519_pub_b64": self.ed25519_pub_b64,
            "scopes": self.scopes,
            "paired_at": self.paired_at,
            "sas": self.sas,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "PairedDevice":
        return cls(
            device_id=d["device_id"],
            name=d.get("name", "Android Device"),
            ed25519_pub_b64=d["ed25519_pub_b64"],
            scopes=list(d.get("scopes", ALL_SCOPES)),
            paired_at=int(d.get("paired_at", 0)),
            sas=d.get("sas", ""),
        )


@dataclass
class PairingToken:
    token: str
    expires_at: int
    scopes: list[str]
    used: bool = False


class TrustStore:
    """Manages paired Pixel devices and short-lived single-use QR pairing tokens."""

    def __init__(self, path: Path):
        self.path = path
        self.devices: dict[str, PairedDevice] = {}
        self.tokens: dict[str, PairingToken] = {}
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        data = json.loads(self.path.read_text(encoding="utf-8"))
        for dev in data.get("devices", []):
            pd = PairedDevice.from_dict(dev)
            self.devices[pd.device_id] = pd
        now = int(time.time())
        for tok in data.get("pending_tokens", []):
            if int(tok.get("expires_at", 0)) > now and not tok.get("used", False):
                pt = PairingToken(
                    token=tok["token"],
                    expires_at=int(tok["expires_at"]),
                    scopes=list(tok.get("scopes", ALL_SCOPES)),
                    used=False,
                )
                self.tokens[pt.token] = pt

    def _save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        now = int(time.time())
        pending = [
            {"token": t.token, "expires_at": t.expires_at, "scopes": t.scopes, "used": t.used}
            for t in self.tokens.values()
            if not t.used and t.expires_at > now
        ]
        payload = {
            "v": PROTOCOL_VERSION,
            "devices": [d.to_dict() for d in self.devices.values()],
            "pending_tokens": pending,
        }
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, json.dumps(payload, indent=2).encode("utf-8"))
        finally:
            os.close(fd)
        os.replace(tmp, self.path)
        os.chmod(self.path, 0o600)

    def reload(self) -> None:
        self.devices.clear()
        self.tokens.clear()
        self._load()

    def create_pairing_token(
        self, ttl_seconds: int = 120, scopes: list[str] | None = None
    ) -> PairingToken:
        self.reload()
        tok_str = b64u_encode(secrets.token_bytes(32))
        pt = PairingToken(
            token=tok_str,
            expires_at=int(time.time()) + ttl_seconds,
            scopes=list(scopes or ALL_SCOPES),
        )
        self.tokens[tok_str] = pt
        self._save()
        return pt

    def process_pair_request(
        self, laptop_identity: DeviceIdentity, req: dict[str, Any]
    ) -> tuple[PairedDevice, dict[str, Any]]:
        """Validate a signed pair_request and return (PairedDevice, signed pair_ack)."""
        self.reload()
        if req.get("type") != "pair_request" or req.get("v") != PROTOCOL_VERSION:
            raise AuthError("Invalid pair_request envelope")

        token = req.get("token", "")
        pt = self.tokens.get(token)
        now = int(time.time())
        if not pt or pt.used or pt.expires_at < now:
            raise AuthError("Pairing token is invalid, used, or expired")

        client_pub_b64 = req.get("client_ed25519_pub", "")
        client_pub_raw = b64u_decode(client_pub_b64)
        client_id = req.get("client_id", "")
        expected_id = derive_device_id(client_pub_raw)
        if client_id != expected_id:
            raise AuthError("client_id does not match Ed25519 public key")

        ts = int(req.get("ts", 0))
        if abs(now - ts) > 300:
            raise AuthError("Pairing request timestamp skew too large")

        signed_msg = (
            b"PGB-PAIR-V1|"
            + laptop_identity.device_id.encode("utf-8")
            + b"|"
            + token.encode("utf-8")
            + b"|"
            + client_pub_raw
            + b"|"
            + str(ts).encode("utf-8")
        )
        sig = b64u_decode(req.get("sig", ""))
        DeviceIdentity.verify(client_pub_raw, sig, signed_msg)

        # Mark token consumed (single-use)
        pt.used = True
        sas = compute_sas(laptop_identity.public_bytes, client_pub_raw)
        device = PairedDevice(
            device_id=client_id,
            name=str(req.get("client_name", "Pixel 11"))[:64],
            ed25519_pub_b64=client_pub_b64,
            scopes=list(pt.scopes),
            paired_at=now,
            sas=sas,
        )
        self.devices[client_id] = device
        self._save()

        ack_signed_msg = (
            b"PGB-PAIR-ACK-V1|"
            + client_id.encode("utf-8")
            + b"|"
            + token.encode("utf-8")
            + b"|"
            + laptop_identity.public_bytes
        )
        ack = {
            "type": "pair_ack",
            "v": PROTOCOL_VERSION,
            "laptop_id": laptop_identity.device_id,
            "laptop_name": laptop_identity.name,
            "sas": sas,
            "scopes": device.scopes,
            "sig": b64u_encode(laptop_identity.sign(ack_signed_msg)),
        }
        return device, ack

    def get_device(self, device_id: str) -> PairedDevice | None:
        self.reload()
        return self.devices.get(device_id)

    def list_devices(self) -> list[PairedDevice]:
        self.reload()
        return list(self.devices.values())

    def revoke_device(self, device_id: str) -> bool:
        self.reload()
        if device_id in self.devices:
            del self.devices[device_id]
            self._save()
            return True
        return False


def build_pair_request(
    client_identity: DeviceIdentity,
    laptop_id: str,
    token: str,
    ts: int | None = None,
) -> dict[str, Any]:
    """Helper for clients/tests to construct a signed pair_request."""
    ts_val = int(time.time()) if ts is None else int(ts)
    signed_msg = (
        b"PGB-PAIR-V1|"
        + laptop_id.encode("utf-8")
        + b"|"
        + token.encode("utf-8")
        + b"|"
        + client_identity.public_bytes
        + b"|"
        + str(ts_val).encode("utf-8")
    )
    return {
        "type": "pair_request",
        "v": PROTOCOL_VERSION,
        "client_id": client_identity.device_id,
        "client_name": client_identity.name,
        "client_ed25519_pub": client_identity.public_b64,
        "token": token,
        "ts": ts_val,
        "sig": b64u_encode(client_identity.sign(signed_msg)),
    }


def verify_pair_ack(
    client_identity: DeviceIdentity,
    laptop_pub_raw: bytes,
    token: str,
    ack: dict[str, Any],
) -> str:
    """Verify laptop's pair_ack signature and return verified SAS."""
    if ack.get("type") != "pair_ack" or ack.get("v") != PROTOCOL_VERSION:
        raise AuthError("Invalid pair_ack envelope")
    signed_msg = (
        b"PGB-PAIR-ACK-V1|"
        + client_identity.device_id.encode("utf-8")
        + b"|"
        + token.encode("utf-8")
        + b"|"
        + laptop_pub_raw
    )
    DeviceIdentity.verify(laptop_pub_raw, b64u_decode(ack.get("sig", "")), signed_msg)
    expected_sas = compute_sas(laptop_pub_raw, client_identity.public_bytes)
    if ack.get("sas") != expected_sas:
        raise AuthError("SAS mismatch in pair_ack")
    return expected_sas


class E2EESession:
    """Active authenticated AES-256-GCM session with directional keys and replay protection."""

    def __init__(
        self,
        role: str,
        session_id: str,
        c2s_key: bytes,
        s2c_key: bytes,
        c2s_nonce_prefix: bytes,
        s2c_nonce_prefix: bytes,
        peer_device_id: str,
        scopes: list[str] | None = None,
    ):
        if role not in ("server", "client"):
            raise ValueError("role must be 'server' or 'client'")
        self.role = role
        self.session_id = session_id
        self.peer_device_id = peer_device_id
        self.scopes = list(scopes or ALL_SCOPES)
        self._c2s_aead = AESGCM(c2s_key)
        self._s2c_aead = AESGCM(s2c_key)
        self._c2s_prefix = c2s_nonce_prefix
        self._s2c_prefix = s2c_nonce_prefix
        self.send_seq = 0
        self.recv_seq = 0
        self.created_at = time.time()

    @property
    def needs_rekey(self) -> bool:
        return self.send_seq >= MAX_REKEY_MESSAGES or self.recv_seq >= MAX_REKEY_MESSAGES

    def _build_nonce(self, prefix: bytes, seq: int) -> bytes:
        return prefix + struct.pack(">Q", seq)

    def _build_aad(self, direction: str, seq: int) -> bytes:
        return f"PGB-FRAME-V1|{self.session_id}|{direction}|{seq}".encode("utf-8")

    def encrypt_json(self, payload: dict[str, Any]) -> dict[str, Any]:
        self.send_seq += 1
        seq = self.send_seq
        if self.role == "client":
            direction = "c2s"
            aead = self._c2s_aead
            nonce = self._build_nonce(self._c2s_prefix, seq)
        else:
            direction = "s2c"
            aead = self._s2c_aead
            nonce = self._build_nonce(self._s2c_prefix, seq)

        plaintext = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        aad = self._build_aad(direction, seq)
        ct = aead.encrypt(nonce, plaintext, aad)
        return {
            "type": "enc",
            "sid": self.session_id,
            "dir": direction,
            "seq": seq,
            "ct": b64u_encode(ct),
        }

    def decrypt_json(self, frame: dict[str, Any]) -> dict[str, Any]:
        if frame.get("type") != "enc":
            raise CryptoError("Expected encrypted frame")
        if frame.get("sid") != self.session_id:
            raise CryptoError("Session ID mismatch")

        expected_dir = "c2s" if self.role == "server" else "s2c"
        direction = frame.get("dir")
        if direction != expected_dir:
            raise CryptoError(f"Direction mismatch: expected {expected_dir}, got {direction}")

        seq = frame.get("seq")
        if not isinstance(seq, int) or seq <= self.recv_seq:
            raise ReplayError(f"Replay or out-of-order seq={seq} (last={self.recv_seq})")

        aead = self._c2s_aead if direction == "c2s" else self._s2c_aead
        prefix = self._c2s_prefix if direction == "c2s" else self._s2c_prefix
        nonce = self._build_nonce(prefix, seq)
        aad = self._build_aad(direction, seq)

        try:
            ct = b64u_decode(frame.get("ct", ""))
            plaintext = aead.decrypt(nonce, ct, aad)
        except (ValueError, InvalidTag) as exc:
            raise CryptoError("AES-GCM authentication failed (tampered or wrong key)") from exc

        self.recv_seq = seq
        return json.loads(plaintext.decode("utf-8"))


class ServerHandshake:
    """Server-side PGB-E2EE-v1 authenticated ephemeral handshake."""

    @staticmethod
    def handle_client_hello(
        laptop_identity: DeviceIdentity,
        trust_store: TrustStore,
        hello: dict[str, Any],
        ephemeral_priv: X25519PrivateKey | None = None,
        server_nonce: bytes | None = None,
    ) -> tuple[dict[str, Any], E2EESession]:
        if hello.get("type") != "client_hello" or hello.get("v") != PROTOCOL_VERSION:
            raise AuthError("Invalid client_hello")

        client_id = hello.get("client_id", "")
        device = trust_store.get_device(client_id)
        if not device:
            raise AuthError(f"Unknown or revoked device: {client_id}")

        c_eph_pub_raw = b64u_decode(hello.get("c_eph_pub", ""))
        c_nonce = b64u_decode(hello.get("c_nonce", ""))
        sig = b64u_decode(hello.get("sig", ""))
        if len(c_eph_pub_raw) != 32 or len(c_nonce) != 16:
            raise AuthError("Malformed ephemeral key or nonce")

        c_signed = (
            b"PGB-HS-C1|"
            + client_id.encode("utf-8")
            + b"|"
            + laptop_identity.device_id.encode("utf-8")
            + b"|"
            + c_eph_pub_raw
            + c_nonce
        )
        DeviceIdentity.verify(device.public_bytes, sig, c_signed)

        s_eph_priv = ephemeral_priv or X25519PrivateKey.generate()
        s_eph_pub_raw = s_eph_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        s_nonce = server_nonce if server_nonce is not None else secrets.token_bytes(16)

        transcript_hash = compute_handshake_transcript_hash(
            client_id=client_id,
            laptop_id=laptop_identity.device_id,
            c_eph_pub_raw=c_eph_pub_raw,
            c_nonce=c_nonce,
            s_eph_pub_raw=s_eph_pub_raw,
            s_nonce=s_nonce,
        )
        server_sig = laptop_identity.sign(b"PGB-HS-S1|" + transcript_hash)

        peer_x25519 = X25519PublicKey.from_public_bytes(c_eph_pub_raw)
        shared_secret = s_eph_priv.exchange(peer_x25519)
        keys = hkdf_derive_session_material(shared_secret, transcript_hash)

        session = E2EESession(
            role="server",
            session_id=keys["session_id"],
            c2s_key=keys["c2s_key"],
            s2c_key=keys["s2c_key"],
            c2s_nonce_prefix=keys["c2s_nonce_prefix"],
            s2c_nonce_prefix=keys["s2c_nonce_prefix"],
            peer_device_id=client_id,
            scopes=device.scopes,
        )
        server_hello = {
            "type": "server_hello",
            "v": PROTOCOL_VERSION,
            "laptop_id": laptop_identity.device_id,
            "s_eph_pub": b64u_encode(s_eph_pub_raw),
            "s_nonce": b64u_encode(s_nonce),
            "sig": b64u_encode(server_sig),
        }
        return server_hello, session


class ClientHandshake:
    """Client-side PGB-E2EE-v1 authenticated ephemeral handshake (used by tests & CLI clients)."""

    def __init__(
        self,
        client_identity: DeviceIdentity,
        laptop_id: str,
        laptop_pub_raw: bytes,
        ephemeral_priv: X25519PrivateKey | None = None,
        client_nonce: bytes | None = None,
    ):
        self.client_identity = client_identity
        self.laptop_id = laptop_id
        self.laptop_pub_raw = laptop_pub_raw
        self._c_eph_priv = ephemeral_priv or X25519PrivateKey.generate()
        self.c_eph_pub_raw = self._c_eph_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.c_nonce = client_nonce if client_nonce is not None else secrets.token_bytes(16)

    def build_client_hello(self) -> dict[str, Any]:
        c_signed = (
            b"PGB-HS-C1|"
            + self.client_identity.device_id.encode("utf-8")
            + b"|"
            + self.laptop_id.encode("utf-8")
            + b"|"
            + self.c_eph_pub_raw
            + self.c_nonce
        )
        sig = self.client_identity.sign(c_signed)
        return {
            "type": "client_hello",
            "v": PROTOCOL_VERSION,
            "client_id": self.client_identity.device_id,
            "c_eph_pub": b64u_encode(self.c_eph_pub_raw),
            "c_nonce": b64u_encode(self.c_nonce),
            "sig": b64u_encode(sig),
        }

    def finish(self, server_hello: dict[str, Any]) -> E2EESession:
        if server_hello.get("type") != "server_hello" or server_hello.get("v") != PROTOCOL_VERSION:
            raise AuthError("Invalid server_hello")
        if server_hello.get("laptop_id") != self.laptop_id:
            raise AuthError("laptop_id mismatch in server_hello")

        s_eph_pub_raw = b64u_decode(server_hello.get("s_eph_pub", ""))
        s_nonce = b64u_decode(server_hello.get("s_nonce", ""))
        sig = b64u_decode(server_hello.get("sig", ""))
        if len(s_eph_pub_raw) != 32 or len(s_nonce) != 16:
            raise AuthError("Malformed server ephemeral key or nonce")

        transcript_hash = compute_handshake_transcript_hash(
            client_id=self.client_identity.device_id,
            laptop_id=self.laptop_id,
            c_eph_pub_raw=self.c_eph_pub_raw,
            c_nonce=self.c_nonce,
            s_eph_pub_raw=s_eph_pub_raw,
            s_nonce=s_nonce,
        )
        DeviceIdentity.verify(self.laptop_pub_raw, sig, b"PGB-HS-S1|" + transcript_hash)

        peer_x25519 = X25519PublicKey.from_public_bytes(s_eph_pub_raw)
        shared_secret = self._c_eph_priv.exchange(peer_x25519)
        keys = hkdf_derive_session_material(shared_secret, transcript_hash)
        return E2EESession(
            role="client",
            session_id=keys["session_id"],
            c2s_key=keys["c2s_key"],
            s2c_key=keys["s2c_key"],
            c2s_nonce_prefix=keys["c2s_nonce_prefix"],
            s2c_nonce_prefix=keys["s2c_nonce_prefix"],
            peer_device_id=self.laptop_id,
        )
