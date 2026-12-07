/**
 * Live Cross-Language E2EE Interop Test:
 * Spawns the real Python BridgeDaemon + ZeroKnowledgeRelay and connects using
 * the browser WebCrypto engine (web-pwa/crypto.js) in Node.js 22!
 *
 * Verifies byte-for-byte Ed25519 + X25519 + HKDF-SHA256 + AES-256-GCM interop
 * across Python and JavaScript over both Direct Local WS and Zero-Knowledge Relay.
 */

import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  ClientHandshake,
  b64uDecode,
  buildPairRequest,
  buildRelayRegister,
  generateIdentity,
  verifyPairAck,
} from "../web-pwa/crypto.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");

function wsExchange(url) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url);
    const queue = [];
    const waiters = [];
    ws.addEventListener("open", () => {
      resolve({
        ws,
        sendJson(obj) {
          ws.send(JSON.stringify(obj));
        },
        recvJson() {
          if (queue.length) return Promise.resolve(queue.shift());
          return new Promise((res, rej) => {
            waiters.push({ res, rej });
          });
        },
        close() {
          ws.close();
        },
      });
    });
    ws.addEventListener("message", (ev) => {
      const parsed = JSON.parse(String(ev.data));
      if (waiters.length) waiters.shift().res(parsed);
      else queue.push(parsed);
    });
    ws.addEventListener("error", (err) => reject(err));
  });
}

async function run() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "pgb-interop-"));
  const helperScript = `
import asyncio, json, sys
from pathlib import Path
sys.path.insert(0, ${JSON.stringify(path.join(repoRoot, "laptop-daemon"))})
sys.path.insert(0, ${JSON.stringify(path.join(repoRoot, "relay-server"))})
from laptop_daemon.server import BridgeDaemon
from relay_server import ZeroKnowledgeRelay

async def main():
    relay = ZeroKnowledgeRelay(host="127.0.0.1", port=0)
    rport = await relay.start()
    rurl = f"ws://127.0.0.1:{rport}/ws"
    daemon = BridgeDaemon(
        config_dir=Path(${JSON.stringify(tmpDir)}),
        host="127.0.0.1",
        port=0,
        relay_url=rurl,
        gemini_api_key="",
        claude_api_key="",
        enable_mdns=False,
        enable_proactive=False,
    )
    daemon.gemini._use_ant_cli = False
    dport = await daemon.start()
    for _ in range(40):
        if daemon.identity.device_id in relay._peers:
            break
        await asyncio.sleep(0.05)
    payload = daemon.create_pairing_payload(ttl_seconds=120)
    payload["local_url"] = f"ws://127.0.0.1:{dport}/ws"
    payload["relay_url"] = rurl
    print(json.dumps(payload), flush=True)
    await asyncio.sleep(30)

asyncio.run(main())
`;

  const proc = spawn("python3", ["-c", helperScript], { stdio: ["ignore", "pipe", "pipe"] });
  let stderrBuf = "";
  proc.stderr.on("data", (d) => (stderrBuf += d.toString()));

  try {
    const pairInfo = await new Promise((resolve, reject) => {
      let buf = "";
      proc.stdout.on("data", (chunk) => {
        buf += chunk.toString();
        const nl = buf.indexOf("\n");
        if (nl !== -1) resolve(JSON.parse(buf.slice(0, nl)));
      });
      proc.on("exit", (code) => reject(new Error(`Python daemon exited ${code}: ${stderrBuf}`)));
    });

    const pixel = await generateIdentity("Pixel 11 WebCrypto");
    const laptopPub = b64uDecode(pairInfo.laptop_ed25519_pub);

    // --- 1. Test Direct Local Wi-Fi E2EE (JS WebCrypto <-> Python Daemon) ---
    const local = await wsExchange(pairInfo.local_url);
    local.sendJson(await buildPairRequest(pixel, pairInfo.laptop_id, pairInfo.token));
    const ack = await local.recvJson();
    const sas = await verifyPairAck(pixel, laptopPub, pairInfo.token, ack);
    assert.match(sas, /^\d{3}-\d{3}$/, "SAS should be XXX-XXX");

    const hs = new ClientHandshake(pixel, pairInfo.laptop_id, laptopPub);
    local.sendJson(await hs.buildClientHello());
    const serverHello = await local.recvJson();
    const session = await hs.finish(serverHello);

    local.sendJson(await session.encryptJson({ id: "js1", cmd: "terminal.exec", args: { command: "echo webcrypto_e2ee_pass" } }));
    const encReply = await local.recvJson();
    assert.equal(encReply.type, "enc");
    assert.ok(!JSON.stringify(encReply).includes("webcrypto_e2ee_pass"), "Ciphertext must hide plaintext!");
    const reply = await session.decryptJson(encReply);
    assert.equal(reply.ok, true);
    assert.equal(reply.stdout.trim(), "webcrypto_e2ee_pass");
    local.close();
    console.log("PASS [1/2]: Local Wi-Fi WebCrypto <-> Python E2EE (SAS=" + sas + ")");

    // --- 2. Test Internet Relay E2EE (JS WebCrypto <-> Relay <-> Python Daemon) ---
    const rel = await wsExchange(pairInfo.relay_url);
    rel.sendJson(await buildRelayRegister(pixel));
    const regAck = await rel.recvJson();
    assert.equal(regAck.ok, true);

    const relayRpc = async (payload) => {
      rel.sendJson({ relay: "forward", to: pairInfo.laptop_id, from: pixel.deviceId, payload });
      const env = await rel.recvJson();
      assert.equal(env.relay, "forward");
      return env.payload;
    };

    const hs2 = new ClientHandshake(pixel, pairInfo.laptop_id, laptopPub);
    const sHello2 = await relayRpc(await hs2.buildClientHello());
    const session2 = await hs2.finish(sHello2);

    const enc2 = await relayRpc(
      await session2.encryptJson({ id: "js2", cmd: "gemini.ask", args: { prompt: "check laptop status" } })
    );
    const reply2 = await session2.decryptJson(enc2);
    assert.equal(reply2.ok, true);
    assert.equal(reply2.tool_actions[0].tool, "get_system_status");
    rel.close();
    console.log("PASS [2/2]: Zero-Knowledge Relay WebCrypto <-> Python E2EE");
  } finally {
    proc.kill("SIGTERM");
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

run().catch((err) => {
  console.error("INTEROP TEST FAILED:", err);
  process.exit(1);
});
