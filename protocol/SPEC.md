# PGB-E2EE-v1 Cryptographic Wire Protocol Specification

Version: `1`  
Primitives: `Ed25519`, `X25519`, `HKDF-SHA256`, `AES-256-GCM`, `SHA-256`  
Encoding: `base64url` without `=` padding; UTF-8 strings; unsigned big-endian integers.

---

## 1. Self-Certifying Device ID

Given a 32-byte raw Ed25519 public key `pub`:

```
device_id = lowercase_hex(SHA-256(pub)[0:16])   // 32 hex chars (128 bits)
```

---

## 2. Out-of-Band Pairing

Laptop generates random 32-byte `token` (`b64url`), valid for `120` seconds, single-use.

### `pair_request` (Client -> Laptop)
```json
{
  "type": "pair_request",
  "v": 1,
  "client_id": "<32-hex>",
  "client_name": "Pixel 11",
  "client_ed25519_pub": "<b64url-32B>",
  "token": "<b64url-32B>",
  "ts": 1796550000,
  "sig": "<b64url-64B>"
}
```
Signed bytes:
```
b"PGB-PAIR-V1|" + utf8(laptop_id) + b"|" + utf8(token) + b"|" + client_ed25519_pub_raw + b"|" + utf8(str(ts))
```

### `pair_ack` (Laptop -> Client)
```json
{
  "type": "pair_ack",
  "v": 1,
  "laptop_id": "<32-hex>",
  "laptop_name": "<hostname>",
  "sas": "482-917",
  "scopes": ["gemini", "system", "media", "input", "clipboard", "files", "shell"],
  "sig": "<b64url-64B>"
}
```
Signed bytes:
```
b"PGB-PAIR-ACK-V1|" + utf8(client_id) + b"|" + utf8(token) + b"|" + laptop_ed25519_pub_raw
```
Short Authentication String (`sas`):
```
h = SHA-256(b"PGB-SAS-V1|" + laptop_ed25519_pub_raw + client_ed25519_pub_raw)
code = uint32_be(h[0:4]) % 1_000_000
sas = f"{code // 1000:03d}-{code % 1000:03d}"
```

---

## 3. Authenticated Ephemeral Handshake

### Step 1: `client_hello` (Client -> Laptop)
Client generates ephemeral X25519 keypair `(c_eph_priv, c_eph_pub)` (32B raw) and 16B random `c_nonce`.

```json
{
  "type": "client_hello",
  "v": 1,
  "client_id": "<32-hex>",
  "c_eph_pub": "<b64url-32B>",
  "c_nonce": "<b64url-16B>",
  "sig": "<b64url-64B>"
}
```
Signed bytes:
```
b"PGB-HS-C1|" + utf8(client_id) + b"|" + utf8(laptop_id) + b"|" + c_eph_pub_raw + c_nonce_raw
```

### Step 2: `server_hello` (Laptop -> Client)
Laptop verifies `client_id` is paired and `sig` is valid. Laptop generates ephemeral X25519 keypair `(s_eph_priv, s_eph_pub)` (32B raw) and 16B random `s_nonce`.

Transcript:
```
transcript = b"PGB-HS-V1|" + utf8(client_id) + b"|" + utf8(laptop_id) + b"|"
             + c_eph_pub_raw + c_nonce_raw + s_eph_pub_raw + s_nonce_raw
transcript_hash = SHA-256(transcript)
```

```json
{
  "type": "server_hello",
  "v": 1,
  "laptop_id": "<32-hex>",
  "s_eph_pub": "<b64url-32B>",
  "s_nonce": "<b64url-16B>",
  "sig": "<b64url-64B>"
}
```
Signed bytes:
```
b"PGB-HS-S1|" + transcript_hash
```

### Step 3: Session Key Derivation
Both sides compute:
```
shared_secret = X25519(my_eph_priv, peer_eph_pub)   // 32 bytes
okm = HKDF-SHA256(ikm=shared_secret, salt=transcript_hash, info=b"PGB-E2EE-V1-KEYS", length=80)

c2s_key          = okm[0:32]
s2c_key          = okm[32:64]
c2s_nonce_prefix = okm[64:68]
s2c_nonce_prefix = okm[68:72]
session_id       = lowercase_hex(okm[72:80])        // 16 hex chars
```

---

## 4. Encrypted Frames

```json
{
  "type": "enc",
  "sid": "<16-hex>",
  "dir": "c2s",
  "seq": 1,
  "ct": "<b64url(ciphertext || 16B-GCM-tag)>"
}
```
- `dir`: `"c2s"` (client to laptop) or `"s2c"` (laptop to client).
- `seq`: Strictly increasing positive integer (`1, 2, 3, ...`) per direction.
- `nonce` (12 bytes): `nonce_prefix (4B) || uint64_be(seq) (8B)`.
- `aad`: `utf8(f"PGB-FRAME-V1|{sid}|{dir}|{seq}")`.
- Plaintext: UTF-8 JSON command/response payload.

---

## 5. Relay Envelope (Zero-Knowledge)

When routed through `relay-server`, any protocol message (handshake or `enc` frame) is wrapped in:
```json
{
  "relay": "forward",
  "to": "<target_device_id>",
  "from": "<sender_device_id>",
  "payload": { ... }
}
```
The relay only checks `to`/`from` routing and never has access to identity private keys, ephemeral keys, or session keys.
