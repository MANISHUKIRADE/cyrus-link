/**
 * PGB-E2EE-v1 WebCrypto implementation (Chrome 130+ on Pixel 11 & Node.js 22+).
 * Byte-for-byte interoperable with laptop_daemon/crypto.py and Android BridgeCrypto.kt.
 */

const enc = new TextEncoder();
const dec = new TextDecoder();
const subtle = globalThis.crypto.subtle;

export const PROTOCOL_VERSION = 1;

export function concatBytes(...arrays) {
  const total = arrays.reduce((sum, a) => sum + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

export function b64uEncode(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = "";
  for (let i = 0; i < u8.length; i++) bin += String.fromCharCode(u8[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function b64uDecode(str) {
  let s = str.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4 !== 0) s += "=";
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function toHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function sha256(bytes) {
  return new Uint8Array(await subtle.digest("SHA-256", bytes));
}

export async function deriveDeviceId(ed25519PubRaw) {
  if (ed25519PubRaw.length !== 32) {
    throw new Error("Ed25519 public key must be 32 raw bytes");
  }
  const digest = await sha256(ed25519PubRaw);
  return toHex(digest.slice(0, 16));
}

export async function computeSas(laptopPubRaw, clientPubRaw) {
  const digest = await sha256(
    concatBytes(enc.encode("PGB-SAS-V1|"), laptopPubRaw, clientPubRaw)
  );
  const view = new DataView(digest.buffer, digest.byteOffset, digest.byteLength);
  const code = view.getUint32(0, false) % 1_000_000;
  const hi = String(Math.floor(code / 1000)).padStart(3, "0");
  const lo = String(code % 1000).padStart(3, "0");
  return `${hi}-${lo}`;
}

export async function generateIdentity(name = "Pixel 11 Web") {
  const kp = await subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const pubRaw = new Uint8Array(await subtle.exportKey("raw", kp.publicKey));
  const privPkcs8 = new Uint8Array(await subtle.exportKey("pkcs8", kp.privateKey));
  const deviceId = await deriveDeviceId(pubRaw);
  return {
    name,
    deviceId,
    publicBytes: pubRaw,
    publicB64: b64uEncode(pubRaw),
    privateKey: kp.privateKey,
    publicKey: kp.publicKey,
    privPkcs8B64: b64uEncode(privPkcs8),
  };
}

export async function importIdentity(saved) {
  const pubRaw = b64uDecode(saved.publicB64);
  const privPkcs8 = b64uDecode(saved.privPkcs8B64);
  const privateKey = await subtle.importKey("pkcs8", privPkcs8, { name: "Ed25519" }, true, ["sign"]);
  const publicKey = await subtle.importKey("raw", pubRaw, { name: "Ed25519" }, true, ["verify"]);
  return {
    name: saved.name || "Pixel 11 Web",
    deviceId: await deriveDeviceId(pubRaw),
    publicBytes: pubRaw,
    publicB64: saved.publicB64,
    privateKey,
    publicKey,
    privPkcs8B64: saved.privPkcs8B64,
  };
}

export async function ed25519Sign(privateKey, messageBytes) {
  return new Uint8Array(await subtle.sign("Ed25519", privateKey, messageBytes));
}

export async function ed25519Verify(pubRaw, sigBytes, messageBytes) {
  const pubKey = await subtle.importKey("raw", pubRaw, { name: "Ed25519" }, false, ["verify"]);
  const ok = await subtle.verify("Ed25519", pubKey, sigBytes, messageBytes);
  if (!ok) throw new Error("Invalid Ed25519 signature");
}

export async function buildPairRequest(identity, laptopId, token, ts = Math.floor(Date.now() / 1000)) {
  const msg = concatBytes(
    enc.encode(`PGB-PAIR-V1|${laptopId}|${token}|`),
    identity.publicBytes,
    enc.encode(`|${ts}`)
  );
  const sig = await ed25519Sign(identity.privateKey, msg);
  return {
    type: "pair_request",
    v: PROTOCOL_VERSION,
    client_id: identity.deviceId,
    client_name: identity.name,
    client_ed25519_pub: identity.publicB64,
    token,
    ts,
    sig: b64uEncode(sig),
  };
}

export async function verifyPairAck(identity, laptopPubRaw, token, ack) {
  if (ack.type !== "pair_ack" || ack.v !== PROTOCOL_VERSION) {
    throw new Error("Invalid pair_ack envelope");
  }
  const msg = concatBytes(
    enc.encode(`PGB-PAIR-ACK-V1|${identity.deviceId}|${token}|`),
    laptopPubRaw
  );
  await ed25519Verify(laptopPubRaw, b64uDecode(ack.sig), msg);
  const expectedSas = await computeSas(laptopPubRaw, identity.publicBytes);
  if (ack.sas !== expectedSas) {
    throw new Error(`SAS mismatch: got ${ack.sas}, expected ${expectedSas}`);
  }
  return expectedSas;
}

export async function buildRelayRegister(identity, ts = Math.floor(Date.now() / 1000)) {
  const msg = enc.encode(`PGB-RELAY-REG-V1|${identity.deviceId}|${ts}`);
  const sig = await ed25519Sign(identity.privateKey, msg);
  return {
    relay: "register",
    device_id: identity.deviceId,
    ed25519_pub: identity.publicB64,
    ts,
    sig: b64uEncode(sig),
  };
}

export async function computeTranscriptHash(clientId, laptopId, cEphPub, cNonce, sEphPub, sNonce) {
  const transcript = concatBytes(
    enc.encode(`PGB-HS-V1|${clientId}|${laptopId}|`),
    cEphPub,
    cNonce,
    sEphPub,
    sNonce
  );
  return sha256(transcript);
}

export async function hkdfDeriveSessionMaterial(sharedSecret, transcriptHash) {
  const hkdfKey = await subtle.importKey("raw", sharedSecret, "HKDF", false, ["deriveBits"]);
  const okm = new Uint8Array(
    await subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: transcriptHash,
        info: enc.encode("PGB-E2EE-V1-KEYS"),
      },
      hkdfKey,
      80 * 8
    )
  );
  return {
    c2sKeyBytes: okm.slice(0, 32),
    s2cKeyBytes: okm.slice(32, 64),
    c2sNoncePrefix: okm.slice(64, 68),
    s2cNoncePrefix: okm.slice(68, 72),
    sessionId: toHex(okm.slice(72, 80)),
  };
}

export class E2EESession {
  constructor(sessionId, c2sKey, s2cKey, c2sPrefix, s2cPrefix) {
    this.sessionId = sessionId;
    this.c2sKey = c2sKey;
    this.s2cKey = s2cKey;
    this.c2sPrefix = c2sPrefix;
    this.s2cPrefix = s2cPrefix;
    this.sendSeq = 0;
    this.recvSeq = 0;
  }

  static async create(material) {
    const c2sKey = await subtle.importKey("raw", material.c2sKeyBytes, { name: "AES-GCM" }, false, ["encrypt"]);
    const s2cKey = await subtle.importKey("raw", material.s2cKeyBytes, { name: "AES-GCM" }, false, ["decrypt"]);
    return new E2EESession(
      material.sessionId,
      c2sKey,
      s2cKey,
      material.c2sNoncePrefix,
      material.s2cNoncePrefix
    );
  }

  _buildNonce(prefix, seq) {
    const nonce = new Uint8Array(12);
    nonce.set(prefix, 0);
    const view = new DataView(nonce.buffer);
    view.setBigUint64(4, BigInt(seq), false);
    return nonce;
  }

  _buildAad(dir, seq) {
    return enc.encode(`PGB-FRAME-V1|${this.sessionId}|${dir}|${seq}`);
  }

  async encryptJson(payload) {
    this.sendSeq += 1;
    const seq = this.sendSeq;
    const nonce = this._buildNonce(this.c2sPrefix, seq);
    const aad = this._buildAad("c2s", seq);
    const pt = enc.encode(JSON.stringify(payload));
    const ct = new Uint8Array(
      await subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 }, this.c2sKey, pt)
    );
    return {
      type: "enc",
      sid: this.sessionId,
      dir: "c2s",
      seq,
      ct: b64uEncode(ct),
    };
  }

  async decryptJson(frame) {
    if (frame.type !== "enc") throw new Error("Expected encrypted frame");
    if (frame.sid !== this.sessionId) throw new Error("Session ID mismatch");
    if (frame.dir !== "s2c") throw new Error(`Direction mismatch: ${frame.dir}`);
    if (!Number.isInteger(frame.seq) || frame.seq <= this.recvSeq) {
      throw new Error(`Replay or out-of-order seq=${frame.seq} (last=${this.recvSeq})`);
    }
    const nonce = this._buildNonce(this.s2cPrefix, frame.seq);
    const aad = this._buildAad("s2c", frame.seq);
    const ct = b64uDecode(frame.ct);
    const pt = new Uint8Array(
      await subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 }, this.s2cKey, ct)
    );
    this.recvSeq = frame.seq;
    return JSON.parse(dec.decode(pt));
  }
}

export class ClientHandshake {
  constructor(identity, laptopId, laptopPubRaw) {
    this.identity = identity;
    this.laptopId = laptopId;
    this.laptopPubRaw = laptopPubRaw;
    this.cEphKp = null;
    this.cEphPubRaw = null;
    this.cNonce = null;
  }

  async buildClientHello() {
    this.cEphKp = await subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
    this.cEphPubRaw = new Uint8Array(await subtle.exportKey("raw", this.cEphKp.publicKey));
    this.cNonce = globalThis.crypto.getRandomValues(new Uint8Array(16));

    const signedMsg = concatBytes(
      enc.encode(`PGB-HS-C1|${this.identity.deviceId}|${this.laptopId}|`),
      this.cEphPubRaw,
      this.cNonce
    );
    const sig = await ed25519Sign(this.identity.privateKey, signedMsg);
    return {
      type: "client_hello",
      v: PROTOCOL_VERSION,
      client_id: this.identity.deviceId,
      c_eph_pub: b64uEncode(this.cEphPubRaw),
      c_nonce: b64uEncode(this.cNonce),
      sig: b64uEncode(sig),
    };
  }

  async finish(serverHello) {
    if (serverHello.type !== "server_hello" || serverHello.v !== PROTOCOL_VERSION) {
      throw new Error("Invalid server_hello");
    }
    if (serverHello.laptop_id !== this.laptopId) {
      throw new Error("laptop_id mismatch in server_hello");
    }
    const sEphPubRaw = b64uDecode(serverHello.s_eph_pub);
    const sNonce = b64uDecode(serverHello.s_nonce);
    const sig = b64uDecode(serverHello.sig);

    const transcriptHash = await computeTranscriptHash(
      this.identity.deviceId,
      this.laptopId,
      this.cEphPubRaw,
      this.cNonce,
      sEphPubRaw,
      sNonce
    );
    await ed25519Verify(
      this.laptopPubRaw,
      sig,
      concatBytes(enc.encode("PGB-HS-S1|"), transcriptHash)
    );

    const peerX25519 = await subtle.importKey("raw", sEphPubRaw, { name: "X25519" }, false, []);
    const sharedSecret = new Uint8Array(
      await subtle.deriveBits({ name: "X25519", public: peerX25519 }, this.cEphKp.privateKey, 256)
    );
    const material = await hkdfDeriveSessionMaterial(sharedSecret, transcriptHash);
    return E2EESession.create(material);
  }
}
