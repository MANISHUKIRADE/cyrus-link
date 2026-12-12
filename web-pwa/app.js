import {
  ClientHandshake,
  b64uDecode,
  buildPairRequest,
  buildRelayRegister,
  generateIdentity,
  importIdentity,
  verifyPairAck,
} from "./crypto.js";

const STORAGE_ID = "pgb_identity_v1";
const STORAGE_LAPTOP = "pgb_laptop_v1";
let USER_NAME = "Friend";

const state = {
  identity: null,
  laptop: null,
  mode: "local", // "local" | "relay"
  ws: null,
  session: null,
  pending: new Map(),
  nextReqId: 1,
  cwd: "",
  wake: "Hey Cyrus",
};

const $ = (id) => document.getElementById(id);
const IS_LOCALHOST = ["127.0.0.1", "localhost", "::1", "[::1]"].includes(location.hostname);
const LOCAL_TOKEN = document.querySelector('meta[name="cyrus-local-token"]')?.content || "";

/* ==========================================================================
   Transport: E2EE (Pixel) or localhost API (laptop browser)
   ========================================================================== */

function setStatus(level, text) {
  $("status-dot").className = `dot ${level}`;
  $("status-text").textContent = text;
}

function localHeaders(extra = {}) {
  const h = { "X-Cyrus-Local": "1", ...extra };
  if (LOCAL_TOKEN) h["X-Cyrus-Token"] = LOCAL_TOKEN;
  return h;
}

async function localApi(path, body = null) {
  const opts = body
    ? {
        method: "POST",
        headers: localHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(body),
      }
    : { method: "GET", headers: localHeaders() };
  const r = await fetch(path, opts);
  return r.json();
}

function canReachLaptop() {
  return Boolean(state.session) || IS_LOCALHOST;
}

/** Run a laptop command over E2EE when paired, or via the localhost API on the laptop itself. */
async function callCmd(cmd, args = {}) {
  if (state.session) return sendCommand(cmd, args);
  if (IS_LOCALHOST) return localApi("/api/local/cmd", { cmd, args });
  throw new Error("Pair your Pixel first");
}

async function ensureIdentity() {
  const raw = localStorage.getItem(STORAGE_ID);
  if (raw) {
    state.identity = await importIdentity(JSON.parse(raw));
  } else {
    state.identity = await generateIdentity("Pixel 11 PWA");
    localStorage.setItem(
      STORAGE_ID,
      JSON.stringify({
        name: state.identity.name,
        publicB64: state.identity.publicB64,
        privPkcs8B64: state.identity.privPkcs8B64,
      })
    );
  }
  const savedLaptop = localStorage.getItem(STORAGE_LAPTOP);
  if (savedLaptop) state.laptop = JSON.parse(savedLaptop);
}

function sendTransport(payload) {
  if (!state.ws || state.ws.readyState !== WebSocket.OPEN) throw new Error("Not connected");
  if (state.mode === "relay") {
    state.ws.send(
      JSON.stringify({ relay: "forward", to: state.laptop.laptop_id, from: state.identity.deviceId, payload })
    );
  } else {
    state.ws.send(JSON.stringify(payload));
  }
}

async function sendCommand(cmd, args = {}) {
  if (!state.session) throw new Error("E2EE session not established");
  const id = `r${state.nextReqId++}`;
  const frame = await state.session.encryptJson({ id, cmd, args });
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      state.pending.delete(id);
      reject(new Error(`Timeout waiting for ${cmd}`));
    }, 60000);
    state.pending.set(id, {
      resolve: (v) => { clearTimeout(timer); resolve(v); },
      reject: (e) => { clearTimeout(timer); reject(e); },
    });
    sendTransport(frame);
  });
}

async function connect() {
  if (!state.laptop) {
    if (!IS_LOCALHOST) setStatus("", "Not paired yet");
    return;
  }
  if (state.ws) { state.ws.close(); state.ws = null; }
  state.session = null;
  const targetUrl =
    state.mode === "relay" && state.laptop.relay_url
      ? state.laptop.relay_url
      : state.laptop.local_url || `${location.protocol === "https:" ? "wss:" : "ws:"}//${location.host}/ws`;

  setStatus("warn", state.mode === "relay" ? "Connecting via relay" : "Connecting on Wi-Fi");
  const ws = new WebSocket(targetUrl);
  state.ws = ws;
  let handshake = null;
  let relayRegistered = state.mode !== "relay";

  ws.onopen = async () => {
    try {
      if (state.mode === "relay") {
        ws.send(JSON.stringify(await buildRelayRegister(state.identity)));
      } else {
        handshake = new ClientHandshake(state.identity, state.laptop.laptop_id, b64uDecode(state.laptop.laptop_ed25519_pub));
        sendTransport(await handshake.buildClientHello());
      }
    } catch (err) {
      setStatus("", `Handshake error: ${err.message}`);
    }
  };

  ws.onmessage = async (ev) => {
    try {
      let msg = JSON.parse(ev.data);
      if (state.mode === "relay") {
        if (!relayRegistered) {
          if (!msg.ok) throw new Error(msg.error || "Relay register failed");
          relayRegistered = true;
          handshake = new ClientHandshake(state.identity, state.laptop.laptop_id, b64uDecode(state.laptop.laptop_ed25519_pub));
          sendTransport(await handshake.buildClientHello());
          return;
        }
        if (msg.relay === "error") { setStatus("", `Relay: ${msg.code}`); return; }
        if (msg.relay !== "forward") return;
        msg = msg.payload;
      }

      if (msg.type === "server_hello" && handshake) {
        state.session = await handshake.finish(msg);
        handshake = null;
        const ready = await sendCommand("session_ready");
        setStatus("ok", `Encrypted · ${ready.laptop_name}`);
        updateTelemetryUI(ready.status);
        refreshAll();
        return;
      }

      if (msg.type === "enc" && state.session) {
        const plain = await state.session.decryptJson(msg);
        if (plain.type === "proactive_alert" && plain.alert) { renderProactiveAlert(plain.alert); return; }
        const entry = state.pending.get(plain.id);
        if (entry) { state.pending.delete(plain.id); entry.resolve(plain); }
        return;
      }
      if (msg.type === "error") setStatus("", `Security error: ${msg.error}`);
    } catch (err) {
      setStatus("", `Crypto error: ${err.message}`);
      ws.close();
    }
  };

  ws.onclose = () => {
    state.session = null;
    if (IS_LOCALHOST) setStatus("ok", "This laptop · local");
    else setStatus("", "Disconnected");
  };
}

async function performPairing(rawText) {
  const info = JSON.parse(rawText.trim());
  const url = info.local_url || `${location.protocol === "https:" ? "wss:" : "ws:"}//${location.host}/ws`;
  $("pair-status").textContent = "Pairing…";

  await new Promise((resolve, reject) => {
    const ws = new WebSocket(url);
    ws.onopen = async () => {
      try {
        ws.send(JSON.stringify(await buildPairRequest(state.identity, info.laptop_id, info.token)));
      } catch (e) { reject(e); }
    };
    ws.onmessage = async (ev) => {
      try {
        const ack = JSON.parse(ev.data);
        if (ack.type === "error") throw new Error(ack.error);
        const sas = await verifyPairAck(state.identity, b64uDecode(info.laptop_ed25519_pub), info.token, ack);
        state.laptop = {
          laptop_id: info.laptop_id,
          laptop_name: ack.laptop_name || info.laptop_name,
          laptop_ed25519_pub: info.laptop_ed25519_pub,
          local_url: info.local_url,
          relay_url: info.relay_url || "",
          sas,
        };
        localStorage.setItem(STORAGE_LAPTOP, JSON.stringify(state.laptop));
        ws.close();
        resolve(sas);
      } catch (e) { ws.close(); reject(e); }
    };
    ws.onerror = () => reject(new Error("WebSocket connection failed"));
  });

  $("pair-status").textContent = `Paired. Security code ${state.laptop.sas}`;
  $("pair-dialog").close();
  await connect();
}

/* ==========================================================================
   Small DOM helpers
   ========================================================================== */

function el(tag, cls = "", text = "") {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text) n.textContent = text;
  return n;
}

function svgIcon(path) {
  const ns = "http://www.w3.org/2000/svg";
  const s = document.createElementNS(ns, "svg");
  s.setAttribute("viewBox", "0 0 24 24");
  s.setAttribute("aria-hidden", "true");
  const p = document.createElementNS(ns, "path");
  p.setAttribute("d", path);
  s.appendChild(p);
  return s;
}

function timeAgo(ts) {
  if (!ts) return "";
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 60) return "Just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  const d = Math.floor(s / 86400);
  return d === 1 ? "Yesterday" : `${d} days ago`;
}

function syncRange(input) {
  const min = Number(input.min || 0);
  const max = Number(input.max || 100);
  const pct = ((Number(input.value) - min) / (max - min)) * 100;
  input.style.setProperty("--p", `${Math.max(0, Math.min(100, pct))}%`);
}

/* ==========================================================================
   Conversation thread
   ========================================================================== */

function setThreadMode(on) {
  $("tab-assistant").classList.toggle("has-thread", on);
}

function appendChat(role, text, toolActions = [], provider = "", isError = false) {
  const log = $("chat-log");
  setThreadMode(true);
  let node;
  if (role === "user") {
    node = el("div", "msg user", text);
  } else {
    node = el("div", `msg bot${isError ? " error" : ""}`);
    const avatar = el("span", "msg-avatar");
    const body = el("div", "msg-body");
    body.textContent = text;
    const chips = [];
    if (provider) chips.push(el("span", "meta-chip", provider));
    for (const act of toolActions) {
      const ok = act.result?.ok !== false;
      chips.push(el("span", `meta-chip ${ok ? "ok" : "err"}`, String(act.tool || "tool").replace(/_/g, " ")));
    }
    const wrap = el("div");
    wrap.appendChild(body);
    const meta = el("div", "msg-meta");
    chips.forEach((c) => meta.appendChild(c));
    if (IS_LOCALHOST && !isError && text) {
      const toolNames = (toolActions || []).map((a) => a.tool).filter(Boolean);
      const mkFb = (label, reward) => {
        const b = el("button", "meta-chip", label);
        b.type = "button";
        b.style.cursor = "pointer";
        b.title = reward > 0 ? "Reinforce this reply (+1)" : "Correct / teach Cyrus (-1)";
        b.onclick = async () => {
          let lesson = "";
          if (reward < 0) {
            lesson = window.prompt("What should Cyrus do differently next time? (optional)") || "";
          }
          const r = await localApi("/api/local/rl", {
            reward,
            reply: text.slice(0, 400),
            tools: toolNames,
            lesson,
            source: "explicit_ui",
          }).catch(() => null);
          if (r?.ok) {
            b.textContent = reward > 0 ? "Reinforced ✓" : "Learned ✓";
            b.classList.add("ok");
            b.disabled = true;
            loadHarnessUI();
          }
        };
        return b;
      };
      meta.append(mkFb("👍", 1), mkFb("👎", -1));
    }
    if (meta.childNodes.length) wrap.appendChild(meta);
    node.append(avatar, wrap);
  }
  log.appendChild(node);
  log.scrollTop = log.scrollHeight;
  return node;
}

function showTyping() {
  const node = el("div", "msg bot typing-msg");
  const avatar = el("span", "msg-avatar");
  const dots = el("div", "typing");
  dots.append(el("span"), el("span"), el("span"));
  node.append(avatar, dots);
  $("chat-log").appendChild(node);
  $("chat-log").scrollTop = $("chat-log").scrollHeight;
  return () => node.remove();
}

/* ==========================================================================
   Orb: state, tone and the live filament renderer
   ========================================================================== */

let orbMode = "idle";
let orbAudio = 0;
const MOODS = {
  warm: "Warm", happy: "Cheerful", curious: "Curious", focused: "Focused",
  calm: "Calm", alert: "Alert", playful: "Playful", empathetic: "Gentle", excited: "Excited",
};

function idleCaption() {
  return `Say “${state.wake}” or tap the orb`;
}

function setOrbState(mode, titleText = "", captionText = "") {
  orbMode = mode;
  $("orb-wrap").className = `orb ${mode}`;
  if (titleText) $("hero-state-title").textContent = titleText;
  if (captionText) $("orb-caption").textContent = captionText;
}

function setTone(mood) {
  const label = MOODS[String(mood || "").toLowerCase()] || "Calm";
  $("tone-chip").textContent = label;
}

function startOrb() {
  const canvas = $("cyrus-orb");
  const ctx = canvas.getContext("2d");
  let W = 1, H = 1, dpr = 1;
  const resize = () => {
    const r = canvas.getBoundingClientRect();
    dpr = Math.min(2, window.devicePixelRatio || 1);
    W = Math.max(1, Math.round(r.width * dpr));
    H = Math.max(1, Math.round(r.height * dpr));
    canvas.width = W;
    canvas.height = H;
  };
  new ResizeObserver(resize).observe(canvas);
  resize();

  const rnd = (a, b) => a + Math.random() * (b - a);
  const rings = Array.from({ length: 22 }, (_, i) => ({
    ax: rnd(0, Math.PI), ay: rnd(0, Math.PI * 2), phase: rnd(0, 10),
    k: 2 + (i % 4), amp: rnd(0.035, 0.085), mix: i / 21, spin: rnd(0.6, 1.4),
  }));
  const sparks = Array.from({ length: 64 }, () => ({
    th: rnd(0, Math.PI * 2), ph: Math.acos(rnd(-1, 1)), sp: rnd(0.2, 0.8), tw: rnd(0, 6), sz: rnd(0.6, 1.6),
  }));

  const PALETTES = {
    idle: [[167, 139, 250], [217, 70, 239], [99, 102, 241]],
    listening: [[103, 232, 249], [129, 140, 248], [34, 211, 238]],
    thinking: [[232, 121, 249], [167, 139, 250], [56, 189, 248]],
    speaking: [[167, 139, 250], [110, 231, 183], [232, 121, 249]],
    followup: [[244, 114, 182], [167, 139, 250], [251, 191, 36]],
    alert: [[251, 191, 36], [244, 114, 182], [251, 146, 60]],
  };
  const MOTION = {
    idle: [1.0, 1.0], listening: [1.5, 1.35], thinking: [2.6, 1.8],
    speaking: [1.9, 1.6], followup: [1.3, 1.2], alert: [1.4, 1.3],
  };
  const cur = PALETTES.idle.map((c) => c.slice());
  let speed = 1, energy = 1, clock = 0, last = performance.now();
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  const lerp = (a, b, t) => a + (b - a) * t;
  const mixColor = (t) => {
    const seg = t * 2;
    const i = Math.min(1, Math.floor(seg));
    const f = seg - i;
    const a = cur[i], b = cur[i + 1];
    return [lerp(a[0], b[0], f), lerp(a[1], b[1], f), lerp(a[2], b[2], f)];
  };

  function frame(now) {
    const dt = Math.min(64, now - last);
    last = now;
    const target = PALETTES[orbMode] || PALETTES.idle;
    for (let i = 0; i < 3; i++) for (let j = 0; j < 3; j++) cur[i][j] = lerp(cur[i][j], target[i][j], 0.05);
    const [ts, te] = MOTION[orbMode] || MOTION.idle;
    speed = lerp(speed, reduce ? 0.3 : ts, 0.04);
    energy = lerp(energy, te + orbAudio * 0.8, 0.06);
    clock += dt * 0.001 * speed;

    ctx.clearRect(0, 0, W, H);
    ctx.globalCompositeOperation = "lighter";
    const cx = W / 2, cy = H / 2;
    const R = Math.min(W, H) * 0.355;
    const gy = clock * 0.35, gx = 0.42 + Math.sin(clock * 0.2) * 0.08;
    const cgy = Math.cos(gy), sgy = Math.sin(gy), cgx = Math.cos(gx), sgx = Math.sin(gx);
    const SEG = 96, CHUNK = 4;

    for (const ring of rings) {
      const col = mixColor(ring.mix);
      const cax = Math.cos(ring.ax), sax = Math.sin(ring.ax);
      const cay = Math.cos(ring.ay + clock * 0.15 * ring.spin), say = Math.sin(ring.ay + clock * 0.15 * ring.spin);
      let prev = null;
      for (let s = 0; s <= SEG; s += CHUNK) {
        ctx.beginPath();
        let depthSum = 0, n = 0;
        for (let q = s; q <= Math.min(SEG, s + CHUNK); q++) {
          const a = (q / SEG) * Math.PI * 2;
          const wob = 1 + ring.amp * energy * Math.sin(ring.k * a + clock * 1.6 * ring.spin + ring.phase)
            + 0.025 * energy * Math.sin(5 * a - clock * 2.1 + ring.phase * 2);
          let x = Math.cos(a) * R * wob, y = Math.sin(a) * R * wob, z = 0;
          // ring orientation
          let y1 = y * cax - z * sax, z1 = y * sax + z * cax; y = y1; z = z1;
          let x1 = x * cay + z * say; z1 = -x * say + z * cay; x = x1; z = z1;
          // global rotation
          x1 = x * cgy + z * sgy; z1 = -x * sgy + z * cgy; x = x1; z = z1;
          y1 = y * cgx - z * sgx; z1 = y * sgx + z * cgx; y = y1; z = z1;
          const persp = 1 / (1 - z / (R * 5));
          const px = cx + x * persp, py = cy + y * persp;
          if (q === s) ctx.moveTo(px, py); else ctx.lineTo(px, py);
          depthSum += (z / R + 1) / 2;
          n++;
        }
        const depth = depthSum / n;
        const alpha = 0.06 + 0.5 * depth * depth;
        ctx.strokeStyle = `rgba(${col[0] | 0},${col[1] | 0},${col[2] | 0},${alpha.toFixed(3)})`;
        ctx.lineWidth = (0.6 + depth * 1.1) * dpr;
        ctx.stroke();
        prev = depth;
      }
    }

    for (const p of sparks) {
      const th = p.th + clock * 0.3 * p.sp;
      let x = R * 1.04 * Math.sin(p.ph) * Math.cos(th);
      let y = R * 1.04 * Math.cos(p.ph);
      let z = R * 1.04 * Math.sin(p.ph) * Math.sin(th);
      const y1 = y * cgx - z * sgx; z = y * sgx + z * cgx; y = y1;
      const depth = (z / R + 1) / 2;
      const tw = 0.5 + 0.5 * Math.sin(clock * 3 + p.tw);
      const a = (0.15 + 0.75 * depth) * tw;
      const col = mixColor(p.tw / 6);
      ctx.fillStyle = `rgba(${Math.min(255, col[0] + 50) | 0},${Math.min(255, col[1] + 50) | 0},255,${a.toFixed(3)})`;
      ctx.beginPath();
      ctx.arc(cx + x, cy + y, p.sz * dpr * (0.6 + depth), 0, Math.PI * 2);
      ctx.fill();
    }
    requestAnimationFrame(frame);
  }
  requestAnimationFrame(frame);
}

/* ==========================================================================
   Live laptop data
   ========================================================================== */

function setRing(id, pct) {
  const ring = $(id);
  if (!ring) return;
  const v = Math.max(0, Math.min(100, Number(pct) || 0));
  ring.style.setProperty("--p", v.toFixed(1));
  ring.querySelector(".ring-num").textContent = pct == null ? "--" : `${Math.round(v)}%`;
  ring.classList.toggle("hot", v >= 90);
}

function updateTelemetryUI(st) {
  if (!st) return;
  if (st.hostname) $("host-name").textContent = st.hostname;
  const batt = st.battery;
  const battText = batt ? `${Math.round(batt.percent)}%${batt.plugged ? " · charging" : ""}` : "On AC power";
  $("m-batt").textContent = batt ? `${Math.round(batt.percent)}%` : "AC";
  $("batt-text").textContent = battText;
  const bb = $("batt-bar");
  bb.style.width = `${batt ? batt.percent : 100}%`;
  bb.className = `bar-fill${batt && batt.percent < 20 && !batt.plugged ? " danger" : ""}`;

  $("m-cpu").textContent = `${Math.round(st.cpu_percent ?? 0)}% / ${Math.round(st.memory_percent ?? 0)}%`;
  setRing("ring-cpu", st.cpu_percent);
  setRing("ring-ram", st.memory_percent);
  setRing("ring-disk", st.disk_percent);

  const vol = st.volume?.percent;
  $("m-vol").textContent = vol != null ? `${vol}%${st.volume.muted ? " · muted" : ""}` : "--";
  if (vol != null) {
    for (const id of ["vol-slider", "np-volume"]) {
      const s = $(id);
      if (document.activeElement !== s) { s.value = vol; syncRange(s); }
    }
    $("vol-label").textContent = `${vol}%`;
  }
  if (st.brightness != null) {
    const s = $("bright-slider");
    if (document.activeElement !== s) { s.value = st.brightness; syncRange(s); }
    $("bright-label").textContent = `${st.brightness}%`;
  }
  const media = st.media || {};
  const title = media.title ? `${media.title}${media.artist ? ` · ${media.artist}` : ""}` : "";
  const status = String(media.status || "").toLowerCase();
  $("m-media").textContent = title || "Nothing playing";
  $("media-title-big").textContent = title || "Nothing playing";
  $("np-title").textContent = title || "Nothing playing";
  $("np-status").textContent = status || "idle";
  const paused = status !== "playing";
  document.querySelectorAll(".media-card, .insights .np").forEach((n) => n.classList.toggle("paused", paused));
}

async function refreshVitals() {
  if (!canReachLaptop() || document.visibilityState !== "visible") return;
  try {
    const r = await callCmd("system.status");
    if (r?.ok) updateTelemetryUI(r.status);
  } catch (_) {}
}

const alerts = new Map();

function handleAlert(alert) {
  alerts.delete(alert.id);
  renderAlerts();
  switchTab("assistant");
  $("chat-input").value = alert.suggested_prompt;
  $("btn-send").click();
}

function renderProactiveAlert(alert) {
  if (!alert || !alert.id || alerts.has(alert.id)) return;
  alerts.set(alert.id, alert);
  renderAlerts();
}

function renderAlerts() {
  const items = [...alerts.values()].reverse();
  // Inline strip (shown on narrow screens without the insights rail)
  const list = $("proactive-list");
  list.textContent = "";
  $("proactive-box").hidden = !items.length;
  for (const alert of items) {
    const row = el("div", "alert-item");
    const text = el("div", "alert-text");
    text.append(el("div", "alert-title", alert.title || "Heads up"), el("div", "alert-msg", alert.message || ""));
    row.appendChild(text);
    if (alert.suggested_prompt) {
      const btn = el("button", "btn btn-primary", "Handle it");
      btn.type = "button";
      btn.onclick = () => handleAlert(alert);
      row.appendChild(btn);
    }
    list.appendChild(row);
  }
  renderGuardian(items);
}

function renderGuardian(items = [...alerts.values()].reverse()) {
  const box = $("guardian-list");
  const tag = $("guardian-tag");
  box.textContent = "";
  if (!items.length) {
    tag.textContent = "All clear";
    tag.className = "muted-tag ok";
    box.appendChild(el("p", "empty-note", "Watching disk, memory, heat, battery and security."));
    return;
  }
  tag.textContent = `${items.length} to review`;
  tag.className = "muted-tag warn";
  document.querySelector(".alert-head strong").textContent =
    items.length === 1 ? "Guardian has 1 suggestion" : `Guardian has ${items.length} suggestions`;
  for (const alert of items.slice(0, 4)) {
    const sev = String(alert.severity || "").toLowerCase();
    const row = el("div", `guardian-item${sev === "critical" ? " critical" : ""}`);
    const txt = el("div");
    txt.append(el("b", "", alert.title || "Heads up"), el("span", "", alert.message || ""));
    if (alert.suggested_prompt) {
      const btn = el("button", "btn btn-primary", "Handle it");
      btn.type = "button";
      btn.onclick = () => handleAlert(alert);
      txt.appendChild(el("br"));
      txt.appendChild(btn);
    }
    row.append(el("i"), txt);
    box.appendChild(row);
  }
}

async function loadAlerts() {
  if (!canReachLaptop()) return;
  try {
    const r = await callCmd("proactive.alerts");
    for (const a of r.alerts || []) renderProactiveAlert(a);
    renderAlerts();
  } catch (_) {}
}

/* ==========================================================================
   Settings, budget, brain, history
   ========================================================================== */

function setBudget(b) {
  const spent = Number(b.total_usd || 0);
  const cap = Number(b.cap_usd || 8.5);
  const pct = Math.min(100, Number(b.pct_used || (spent / cap) * 100 || 0));
  const cls = `bar-fill${b.capped ? " danger" : pct >= 80 ? " warn" : ""}`;
  $("budget-spent").textContent = `$${spent.toFixed(2)}`;
  $("budget-cap-text").textContent = `$${cap.toFixed(2)}`;
  $("budget-mini-spent").textContent = `$${spent.toFixed(2)}`;
  $("budget-mini-cap").textContent = `of $${cap.toFixed(2)}`;
  for (const id of ["budget-bar", "budget-mini-bar"]) {
    $(id).style.width = `${Math.max(pct, 1.5)}%`;
    $(id).className = cls;
  }
  const free = Number(b.tts_free_remaining ?? 1000000);
  $("budget-mini-note").textContent = b.capped
    ? "Cap reached. Using free voices until next month."
    : `${(free / 1000).toFixed(0)}k free HD voice characters left`;
}

async function loadSettingsUI() {
  try {
    const data = state.session ? await sendCommand("config.get") : IS_LOCALHOST ? await localApi("/api/local/config") : null;
    if (!data || !data.ok) return;
    const c = data.config || {};
    const name = c.assistant_name || "Cyrus";
    if (c.owner_name && c.owner_name.trim()) {
      USER_NAME = c.owner_name.trim();
      setGreeting();
    }
    if ($("cfg-owner-name")) $("cfg-owner-name").value = c.owner_name || "";
    $("brand-name").textContent = name;
    document.querySelectorAll(".mobile-brand .brand-word").forEach((n) => (n.textContent = name));
    document.querySelector(".watermark").textContent = name;
    document.title = name;
    $("chat-input").placeholder = `Ask ${name} anything…`;
    state.wake = (c.wake_word || "hey cyrus").replace(/\b\w/g, (m) => m.toUpperCase());
    if (orbMode === "idle") $("orb-caption").textContent = idleCaption();

    $("cfg-name").value = name;
    $("cfg-wake").value = c.wake_word || "hey cyrus";
    $("cfg-provider").value = c.ai_provider || "auto";
    $("cfg-tts-engine").value = c.tts_engine || "auto";
    $("cfg-tts-voice").value = c.tts_voice || "en-IN-Chirp3-HD-Charon";
    $("cfg-stt-engine").value = c.stt_engine || "cloud_chirp3_hybrid";
    $("cfg-stt-lang").value = c.stt_language || "en-IN";
    $("cfg-gcp-region").value = c.gcp_region || "us";
    $("cfg-gcp-project").value = c.gcp_project_id || data.cloud_auth?.project_id || "";
    $("cfg-budget").value = c.monthly_budget_usd ?? 8.5;
    $("cfg-budget-val").textContent = `$${Number(c.monthly_budget_usd ?? 8.5).toFixed(2)}`;
    $("cfg-followup").value = c.followup_seconds ?? 20;
    $("cfg-followup-val").textContent = `${c.followup_seconds ?? 20}s`;
    $("cfg-vad").value = c.vad_sensitivity ?? 1.55;
    $("cfg-vad-val").textContent = `${Number(c.vad_sensitivity ?? 1.55).toFixed(2)}x`;
    $("cfg-speak").checked = c.speak_replies !== false;
    if ($("cfg-stt-free-only")) $("cfg-stt-free-only").checked = c.stt_free_tier_only !== false;
    if ($("cfg-screen-share")) $("cfg-screen-share").checked = c.screen_share_enabled !== false;
    if ($("cfg-vp-enabled")) $("cfg-vp-enabled").checked = c.voiceprint_enabled !== false;
    if ($("cfg-llm-enabled")) $("cfg-llm-enabled").checked = c.local_llm_enabled === true;
    if ($("cfg-llm-url")) $("cfg-llm-url").value = c.local_llm_url || "http://127.0.0.1:11434";
    if ($("cfg-llm-model")) $("cfg-llm-model").value = c.local_llm_model || "";
    if ($("cfg-vp-thr")) {
      $("cfg-vp-thr").value = c.voiceprint_threshold ?? 0.72;
      $("cfg-vp-thr-val").textContent = Number(c.voiceprint_threshold ?? 0.72).toFixed(2);
    }
    if (data.voiceprint && $("vp-badge")) {
      const vp = data.voiceprint;
      $("vp-badge").className = `badge${vp.enrolled ? " on" : ""}`;
      $("vp-badge").textContent = vp.enrolled ? `${vp.sample_count} sample${vp.sample_count === 1 ? "" : "s"} enrolled` : "Not enrolled";
    }
    document.querySelectorAll('input[type="range"]').forEach(syncRange);

    const b = data.cloud_budget || {};
    const ca = data.cloud_auth || {};
    setBudget(b);
    $("budget-summary").textContent =
      `${b.stt_minutes || 0} min of Chirp 3 listening this month. ` +
      (ca.stt_v2_ready ? `Google Cloud connected (${ca.project_id}).` : "Google Cloud not connected, using free voices.");

    const k = data.keys || {};
    const badges = $("keys-badges");
    badges.textContent = "";
    for (const [label, on] of [
      ["Gemini", k.gemini_api_key_set],
      ["Claude", k.ant_oauth_logged_in || k.anthropic_api_key_set],
      ["Chirp 3", ca.stt_v2_ready],
    ]) badges.appendChild(el("span", `badge${on ? " on" : ""}`, `${label} ${on ? "connected" : "not set"}`));
  } catch (_) {}
}

async function loadHarnessUI() {
  if (!IS_LOCALHOST) return;
  try {
    const h = await localApi("/api/local/harness");
    if (!h?.ok) return;
    $("brain-mem").textContent = (h.memories_count ?? 0) + (h.graph_edges_count ?? 0);
    $("brain-cache").textContent = h.total_cache_hits ?? 0;
    $("brain-runs").textContent = h.total_runs ?? 0;
    renderUsageUI(h.ai_usage);
    loadLocalLLMStatus();
    loadPermissionsUI();
    const grid = $("harness-summary");
    grid.textContent = "";
    const mems = (h.memories || []).slice(0, 4).map((m) => `${m.key}: ${m.value}`).join("  ·  ");
    const edges = (h.graph?.recent_edges || []).slice(0, 4).map((e) => `${e.source} → ${e.relation} → ${e.target}`).join("  ·  ");
    const rl = h.rl || {};
    const rlTop = (rl.policies || []).slice(0, 3).map((p) => `[Q=${Number(p.q_score).toFixed(1)}] ${p.rule_text}`).join("  ·  ");
    for (const [k, v] of [
      ["Knowledge graph", `${h.graph_nodes_count ?? 0} nodes · ${h.graph_edges_count ?? 0} relations`],
      ["Graph links", edges || "Say facts or projects to grow graph"],
      ["Reinforcement learning", `${rl.policies_count ?? 0} policies · ${rl.total_signals ?? 0} feedback signals`],
      ["Learned habits", rlTop || "Praise or correct Cyrus to reinforce habits"],
      ["Tasks run", `${h.total_runs} (${h.success_runs} succeeded)`],
      ["Average time", `${h.avg_duration_ms} ms`],
      ["Cache", `${h.total_cache_hits} hits · ${h.active_cache_entries} active`],
      ["Default browser", h.browsers?.current_default || "Unknown"],
      ["MCP servers", (h.mcp?.servers || []).join(", ") || "None yet"],
      ["Memories", mems || "Nothing yet"],
    ]) {
      const kv = el("div", "kv");
      kv.append(el("div", "kv-k", k), el("div", "kv-v", String(v)));
      grid.appendChild(kv);
    }
  } catch (_) {}
}

function renderUsageUI(u) {
  if (!u || !$("usage-grid")) return;
  if ($("usage-month-tag") && u.month) $("usage-month-tag").textContent = u.month;
  if ($("usage-total-usd")) $("usage-total-usd").textContent = `$${Number(u.total_usd || 0).toFixed(4)}`;
  if ($("usage-saved-note")) {
    const saved = Number(u.local_llm_saved_usd || 0);
    $("usage-saved-note").textContent = saved > 0
      ? `est. spend · $${saved.toFixed(4)} saved via Local LLM`
      : "estimated AI spend";
  }
  const grid = $("usage-grid");
  grid.textContent = "";
  const bp = u.by_provider || {};
  const entries = [
    ["Claude", bp.claude],
    ["Gemini", bp.gemini],
    ["Local LLM ($0)", bp.local_llm],
  ];
  for (const [label, info] of entries) {
    const kv = el("div", "kv");
    const calls = info?.calls || 0;
    const toks = (info?.input_tokens || 0) + (info?.output_tokens || 0);
    const usd = info?.estimated_usd || 0;
    kv.append(
      el("div", "kv-k", label),
      el("div", "kv-v", `${calls} calls · ${toks.toLocaleString()} tok · $${Number(usd).toFixed(4)}`)
    );
    grid.appendChild(kv);
  }
}

async function loadLocalLLMStatus() {
  if (!IS_LOCALHOST || !$("llm-badge")) return;
  try {
    const st = await localApi("/api/local/llm");
    $("llm-badge").className = `badge${st.online ? " on" : ""}`;
    $("llm-badge").textContent = st.online
      ? `Online · ${st.active_model || st.api_type}`
      : "Offline";
  } catch (_) {}
}

async function loadDevOpsUI() {
  if (!IS_LOCALHOST || !$("devops-ports")) return;
  try {
    const data = await localApi("/api/local/devops");
    if (!data?.ok) return;
    const portsBox = $("devops-ports");
    const dockerBox = $("devops-docker");
    portsBox.textContent = "";
    dockerBox.textContent = "";
    const ports = (data.ports || []).filter((p) => p.port >= 1024).slice(0, 12);
    if (!ports.length) {
      portsBox.appendChild(el("p", "empty-note", "No local user listening ports detected."));
    } else {
      for (const p of ports) {
        const row = el("div", "guardian-item");
        const txt = el("div");
        txt.append(
          el("b", "", `:${p.port} · ${p.process || p.proto}`),
          el("span", "", `${p.address}${p.pid ? ` · PID ${p.pid}` : ""}`)
        );
        if (p.pid && p.port !== 8764 && p.port !== 8765) {
          const kb = el("button", "btn btn-danger", "Kill");
          kb.type = "button";
          kb.style.marginLeft = "auto";
          kb.onclick = async () => {
            $("devops-status").textContent = `Stopping :${p.port}…`;
            const r = await localApi("/api/local/devops", { action: "kill_port", port: p.port });
            $("devops-status").textContent = r.ok ? `Stopped port ${p.port}.` : (r.error || "Could not stop port.");
            loadDevOpsUI();
          };
          row.append(el("i"), txt, kb);
        } else {
          row.append(el("i"), txt);
        }
        portsBox.appendChild(row);
      }
    }
    const containers = data.containers || [];
    if (containers.length) {
      for (const c of containers.slice(0, 8)) {
        const row = el("div", "guardian-item");
        const txt = el("div");
        txt.append(el("b", "", `${c.name} (${c.state || "docker"})`), el("span", "", `${c.image} · ${c.status}`));
        const rb = el("button", "btn", "Restart");
        rb.type = "button";
        rb.style.marginLeft = "auto";
        rb.onclick = async () => {
          $("devops-status").textContent = `Restarting ${c.name}…`;
          const r = await localApi("/api/local/devops", { action: "docker_restart", container: c.name });
          $("devops-status").textContent = r.ok ? `Restarted ${c.name}.` : (r.error || "Restart failed.");
          loadDevOpsUI();
        };
        row.append(el("i"), txt, rb);
        dockerBox.appendChild(row);
      }
    } else {
      const sshCount = (data.ssh_hosts || []).length;
      $("devops-status").textContent =
        `${ports.length} active dev ports · ${data.docker_available ? "0 containers" : "Docker not installed"}` +
        (sshCount ? ` · ${sshCount} SSH hosts` : "");
    }
  } catch (_) {}
}

async function loadPermissionsUI() {
  if (!IS_LOCALHOST || !$("perm-card")) return;
  try {
    const data = await localApi("/api/local/permissions");
    const pending = data?.pending || [];
    $("perm-card").hidden = !pending.length;
    if (!pending.length) return;
    $("perm-tag").textContent = `${pending.length} waiting`;
    const box = $("perm-list");
    box.textContent = "";
    for (const p of pending) {
      const row = el("div", "guardian-item");
      const txt = el("div");
      txt.append(
        el("b", "", p.permission.replace(/_/g, " ")),
        el("span", "", p.action_summary || "Permission requested")
      );
      const actions = el("div", "btn-row");
      actions.style.marginTop = "8px";
      const approveOnce = el("button", "btn btn-primary", "Approve & Run");
      approveOnce.type = "button";
      approveOnce.onclick = () => resolvePermission(p.id, "approve", false);
      const approveAlways = el("button", "btn", "Always");
      approveAlways.type = "button";
      approveAlways.onclick = () => resolvePermission(p.id, "approve", true);
      const deny = el("button", "btn btn-danger", "Deny");
      deny.type = "button";
      deny.onclick = () => resolvePermission(p.id, "deny", false);
      actions.append(approveOnce, approveAlways, deny);
      txt.appendChild(actions);
      row.append(el("i"), txt);
      box.appendChild(row);
    }
  } catch (_) {}
}

async function resolvePermission(id, action, always) {
  try {
    const res = await localApi("/api/local/permissions", { id, action, always });
    await loadPermissionsUI();
    if (action === "approve") {
      const summary = res?.result?.ok
        ? `Permission '${res.permission}' approved and executed successfully.`
        : `Permission '${res.permission}' approved (${res?.result?.error || "done"}).`;
      appendChat("bot", summary, [], "Permissions");
    }
  } catch (e) {
    appendChat("bot", `Could not resolve permission: ${e.message}`, [], "Permissions", true);
  }
}

async function loadVoiceHistoryUI() {
  try {
    const data = state.session ? await sendCommand("voice.history") : IS_LOCALHOST ? await localApi("/api/local/voice-history") : null;
    if (!data || !data.ok) return;
    const merged = [];
    const seen = new Set();
    for (const ep of (data.episodes || []).slice().reverse()) {
      const u = (ep.user_text || "").trim();
      if (!u) continue;
      const key = `${u.toLowerCase()}::${Math.floor((ep.ts || 0) / 10)}`;
      if (seen.has(key)) continue;
      seen.add(key);
      merged.push({ user: u, reply: ep.reply_text || "", ts: ep.ts, provider: ep.channel || "" });
    }
    for (const e of (data.history || []).filter((x) => x.type === "turn" && x.user).reverse()) {
      const u = (e.user || "").trim();
      const key = `${u.toLowerCase()}::${Math.floor((e.ts || 0) / 10)}`;
      if (seen.has(key)) continue;
      seen.add(key);
      merged.push({ user: u, reply: e.reply || "", ts: e.ts, provider: e.provider || "" });
    }
    merged.sort((a, b) => (b.ts || 0) - (a.ts || 0));
    const items = merged;
    const recent = $("recent-list");
    const hist = $("voice-history");
    recent.textContent = "";
    hist.textContent = "";
    if (!items.length) {
      recent.appendChild(el("p", "empty-note", "Your voice conversations will appear here."));
      hist.appendChild(el("p", "empty-note", "No voice turns yet."));
      return;
    }
    for (const item of items.slice(0, 14)) {
      const btn = el("button", "recent-item");
      btn.type = "button";
      btn.title = item.user;
      btn.append(el("span", "recent-q", item.user), el("span", "recent-t", timeAgo(item.ts)));
      btn.onclick = () => {
        switchTab("assistant");
        appendChat("user", item.user);
        appendChat("bot", item.reply || "", [], item.provider || "");
      };
      recent.appendChild(btn);
    }
    for (const item of items.slice(0, 20)) {
      const card = el("div", "history-item");
      card.append(el("div", "history-q", item.user), el("div", "history-a", item.reply || ""));
      hist.appendChild(card);
    }
  } catch (_) {}
}

/* ==========================================================================
   Background voice sync (laptop "Hey Cyrus" listener -> orb)
   ========================================================================== */

let lastHudSyncTs = 0;
function startLocalHudSync() {
  if (!IS_LOCALHOST) return;
  setInterval(async () => {
    try {
      const res = await localApi("/api/local/hud-state");
      const h = res?.hud;
      if (!h || !h.ts) return;
      const now = Date.now() / 1000;
      const expired = h.state === "idle" || (h.expires_at && now > h.expires_at && now > (h.followup_until || 0));
      if (h.ts === lastHudSyncTs && !expired) return;
      if (h.ts === lastHudSyncTs && expired && orbMode === "idle") return;
      lastHudSyncTs = h.ts;
      if (expired) {
        orbAudio = 0;
        if (!voiceBusy) setOrbState("idle", "Ready when you are", idleCaption());
        return;
      }
      orbAudio = Number(h.audio_level || 0);
      setTone(h.mood);
      const titles = {
        wake: "Listening", listening: "Listening", thinking: "Thinking",
        speaking: "Speaking", followup: "Still listening", alert: h.subtitle || "Heads up",
      };
      setOrbState(h.state === "wake" ? "listening" : h.state, titles[h.state] || "Cyrus", h.reply_text || h.user_text || h.subtitle || "");
      if (h.state === "speaking") loadVoiceHistoryUI();
    } catch (_) {}
  }, 450);
}

/* ==========================================================================
   Wiring
   ========================================================================== */

let voiceBusy = false;
const TAB_NAMES = { assistant: "Assistant", control: "Controls", input: "Trackpad", terminal: "Terminal", files: "Files", settings: "Settings" };

function switchTab(tab) {
  document.querySelectorAll("[data-tab]").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === `tab-${tab}`));
  $("page-crumb").textContent = TAB_NAMES[tab] || "";
  if (tab === "files") refreshFiles().catch(() => {});
  if (tab === "settings") { loadSettingsUI(); loadHarnessUI(); loadVoiceHistoryUI(); }
  if (tab === "control") refreshVitals();
}

async function refreshFiles() {
  if (!canReachLaptop()) return;
  const res = await callCmd("files.list", { path: state.cwd });
  if (!res.ok) return;
  state.cwd = res.cwd || "";
  $("files-cwd").textContent = state.cwd ? `~/${state.cwd}` : "~";
  const list = $("files-list");
  list.textContent = "";
  const entries = res.entries || [];
  if (!entries.length) list.appendChild(el("p", "empty-note", "This folder is empty."));
  for (const item of entries) {
    const row = el("div", "file-row");
    const ico = el("span", `file-ico ${item.is_dir ? "dir" : "doc"}`);
    ico.appendChild(svgIcon(item.is_dir
      ? "M3.5 7.5a2 2 0 0 1 2-2h4l2 2h7a2 2 0 0 1 2 2v7a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2z"
      : "M14 3.5H7a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8.5zM14 3.5v5h5"));
    const name = el("span", "file-name", item.name);
    const btn = el("button", "btn", item.is_dir ? "Open" : "Download");
    btn.type = "button";
    const open = async () => {
      if (item.is_dir) { state.cwd = item.path; await refreshFiles(); }
      else await downloadFile(item.path, item.name);
    };
    btn.onclick = open;
    if (item.is_dir) { row.style.cursor = "pointer"; row.ondblclick = open; }
    row.append(ico, name, btn);
    list.appendChild(row);
  }
}

async function downloadFile(path, name) {
  const chunks = [];
  let offset = 0;
  while (true) {
    const res = await callCmd("files.read_chunk", { path, offset, length: 262144 });
    if (!res.ok) { alert(res.error); return; }
    const bin = atob(res.data_b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    chunks.push(bytes);
    offset += bytes.length;
    if (res.eof) break;
  }
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob(chunks));
  a.download = name;
  a.click();
}

function wireUI() {
  document.querySelectorAll("[data-tab]").forEach((btn) => (btn.onclick = () => switchTab(btn.dataset.tab)));

  let pairCountdownTimer = null;
  async function loadLocalPairingQr() {
    if (pairCountdownTimer) { clearInterval(pairCountdownTimer); pairCountdownTimer = null; }
    const qrBox = $("pair-qr-box");
    const qrMeta = $("pair-qr-meta");
    const qrJson = $("pair-qr-json");
    qrBox.innerHTML = `<span style="color:#444;font-size:13px;">Generating QR…</span>`;
    qrMeta.textContent = "";
    try {
      const data = await localApi("/api/local/pair", {});
      if (!data.ok) throw new Error(data.error || "Failed to create pairing token");
      if (data.qr_svg) {
        const img = document.createElement("img");
        img.alt = "Cyrus Link Pairing QR Code";
        img.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(data.qr_svg);
        qrBox.replaceChildren(img);
      } else {
        qrBox.innerHTML = `<span style="color:#444;font-size:12px;">Install qrcode for SVG; copy JSON below</span>`;
      }
      qrJson.value = data.payload_json || "";
      let remaining = Number(data.expires_in || 180);
      const url = data.payload?.local_url || "";
      const tick = () => {
        if (remaining <= 0) {
          qrMeta.textContent = "QR expired — click New QR to generate another.";
          if (pairCountdownTimer) { clearInterval(pairCountdownTimer); pairCountdownTimer = null; }
          return;
        }
        qrMeta.textContent = `${url} · expires in ${remaining}s`;
        remaining -= 1;
      };
      tick();
      pairCountdownTimer = setInterval(tick, 1000);
    } catch (e) {
      qrBox.innerHTML = `<span style="color:#b91c1c;font-size:12px;">${e.message}</span>`;
    }
  }

  $("btn-pair-open").onclick = () => {
    const qrView = $("pair-qr-view");
    const remoteView = $("pair-remote-view");
    if (IS_LOCALHOST && qrView && remoteView) {
      qrView.hidden = false;
      remoteView.hidden = true;
      $("pair-dialog").showModal();
      loadLocalPairingQr();
    } else {
      if (qrView) qrView.hidden = true;
      if (remoteView) remoteView.hidden = false;
      $("pair-dialog").showModal();
    }
  };
  $("btn-pair-refresh").onclick = () => loadLocalPairingQr();
  $("btn-pair-copy").onclick = async () => {
    try {
      await navigator.clipboard.writeText($("pair-qr-json").value);
      $("btn-pair-copy").textContent = "Copied ✓";
      setTimeout(() => ($("btn-pair-copy").textContent = "Copy JSON"), 1600);
    } catch {}
  };
  $("btn-pair-qr-close").onclick = () => {
    if (pairCountdownTimer) { clearInterval(pairCountdownTimer); pairCountdownTimer = null; }
    $("pair-dialog").close();
  };
  $("btn-pair-cancel").onclick = () => $("pair-dialog").close();
  $("btn-pair-submit").onclick = async () => {
    try { await performPairing($("pair-json").value); }
    catch (e) { $("pair-status").textContent = `Pairing failed: ${e.message}`; }
  };
  $("btn-mode").onclick = () => {
    state.mode = state.mode === "local" ? "relay" : "local";
    $("btn-mode").textContent = state.mode === "local" ? "Wi-Fi" : "Relay";
    connect();
  };
  $("btn-alerts-clear").onclick = (e) => {
    e.stopPropagation();
    alerts.clear();
    renderAlerts();
  };
  document.querySelector(".alert-head").addEventListener("click", () => $("proactive-box").classList.toggle("open"));

  // Chat
  let voiceModeActive = false;
  const submitChat = async (fromVoice = false) => {
    const prompt = $("chat-input").value.trim();
    if (!prompt) return;
    $("chat-input").value = "";
    const provider = $("ai-provider").value || "auto";
    appendChat("user", prompt);
    voiceBusy = true;
    setOrbState("thinking", "Thinking", prompt);
    const stopTyping = showTyping();
    try {
      const res = state.session
        ? await sendCommand("gemini.ask", { prompt, provider })
        : IS_LOCALHOST
        ? await localApi("/api/local/ask", { prompt, provider })
        : (() => { throw new Error("Pair your Pixel first"); })();
      stopTyping();
      const badge = res.provider ? res.provider.charAt(0).toUpperCase() + res.provider.slice(1) : "";
      const reply = res.reply || res.error || "Done.";
      appendChat("bot", reply, res.tool_actions || [], badge, !res.reply && !!res.error);
      if (res.mood) setTone(res.mood);
      setOrbState(fromVoice ? "speaking" : "idle", fromVoice ? "Speaking" : "Ready when you are", fromVoice ? reply.slice(0, 160) : idleCaption());
      loadHarnessUI();
      if (fromVoice) {
        if (state.session) await sendCommand("voice.test", { text: reply }).catch(() => {});
        else if (IS_LOCALHOST) await localApi("/api/local/test-voice", { text: reply }).catch(() => {});
        if (voiceModeActive) startBrowserVoice(true);
        else setOrbState("idle", "Ready when you are", idleCaption());
      }
    } catch (e) {
      stopTyping();
      setOrbState("idle", "Ready when you are", idleCaption());
      appendChat("bot", `I could not finish that: ${e.message}`, [], "", true);
    } finally {
      voiceBusy = false;
    }
  };
  $("btn-send").onclick = () => submitChat(false);
  $("chat-input").onkeydown = (e) => { if (e.key === "Enter") submitChat(false); };

  function startBrowserVoice(isFollowup = false) {
    const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
    if (!SR) {
      setOrbState("idle", "Voice is on the laptop mic", `Say “${state.wake}” out loud, I am always listening there.`);
      voiceModeActive = false;
      $("btn-voice").classList.remove("active");
      return;
    }
    const rec = new SR();
    rec.lang = "en-IN";
    $("btn-voice").classList.add("active");
    setOrbState("listening", isFollowup ? "Still listening" : "Listening", "Go ahead, I am listening");
    rec.onresult = (ev) => {
      const spoken = ev.results[0][0].transcript;
      if (/^(stop|goodbye|bye|thanks|thank you)$/i.test(spoken.trim())) {
        voiceModeActive = false;
        $("btn-voice").classList.remove("active");
        setOrbState("idle", "Ready when you are", idleCaption());
        return;
      }
      $("chat-input").value = spoken;
      submitChat(true);
    };
    rec.onerror = () => {
      voiceModeActive = false;
      $("btn-voice").classList.remove("active");
      setOrbState("idle", "Ready when you are", idleCaption());
    };
    rec.onend = () => { if (!voiceModeActive) $("btn-voice").classList.remove("active"); };
    rec.start();
  }
  const toggleVoice = () => {
    voiceModeActive = !voiceModeActive;
    if (voiceModeActive) startBrowserVoice(false);
    else { $("btn-voice").classList.remove("active"); setOrbState("idle", "Ready when you are", idleCaption()); }
  };
  $("btn-voice").onclick = toggleVoice;
  $("orb-wrap").onclick = toggleVoice;
  $("orb-wrap").onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggleVoice(); } };
  $("btn-new-chat").onclick = () => {
    $("chat-log").textContent = "";
    setThreadMode(false);
    switchTab("assistant");
    setOrbState("idle", "Ready when you are", idleCaption());
    $("chat-input").focus();
  };
  document.querySelectorAll("#bento-quick .suggest").forEach((tile) => {
    tile.onclick = () => { $("chat-input").value = tile.dataset.quick; submitChat(false); };
  });

  // Range fill
  document.querySelectorAll('input[type="range"]').forEach((r) => {
    syncRange(r);
    r.addEventListener("input", () => syncRange(r));
  });

  // Controls
  const safe = (fn) => async (...a) => { try { await fn(...a); } catch (e) { console.warn(e); } };
  $("btn-refresh-status").onclick = safe(refreshVitals);
  const setVolume = safe(async (v) => {
    $("vol-label").textContent = `${v}%`;
    await callCmd("system.volume", { percent: Number(v) });
    refreshVitals();
  });
  $("vol-slider").onchange = (e) => setVolume(e.target.value);
  $("np-volume").onchange = (e) => setVolume(e.target.value);
  $("bright-slider").onchange = safe(async (e) => {
    $("bright-label").textContent = `${e.target.value}%`;
    await callCmd("system.brightness", { percent: Number(e.target.value) });
  });
  $("btn-mute").onclick = safe(async () => { await callCmd("system.mute"); refreshVitals(); });
  const media = (action) => safe(async () => { await callCmd("media.control", { action }); setTimeout(refreshVitals, 400); });
  $("btn-prev").onclick = media("previous");
  $("btn-playpause").onclick = media("play-pause");
  $("btn-next").onclick = media("next");
  document.querySelectorAll("[data-media]").forEach((b) => (b.onclick = media(b.dataset.media)));
  $("btn-notify").onclick = safe(() => callCmd("system.notify", { title: "Cyrus", body: "Hello from your assistant." }));
  $("btn-lock").onclick = safe(() => { if (confirm("Lock the laptop screen?")) return callCmd("system.lock"); });
  $("btn-suspend").onclick = safe(() => { if (confirm("Suspend the laptop?")) return callCmd("system.suspend"); });
  $("btn-screen-peek").onclick = async () => {
    $("screen-status").textContent = "Capturing…";
    try {
      const r = await callCmd("screen.snapshot");
      if (!r.ok) { $("screen-status").textContent = r.error || "Capture failed"; return; }
      const img = $("screen-img");
      img.src = `data:${r.mime || "image/png"};base64,${r.data_b64}`;
      img.hidden = false;
      $("screen-status").textContent = `Captured just now · ${Math.round((r.size || 0) / 1024)} KB`;
    } catch (e) { $("screen-status").textContent = `Could not capture: ${e.message}`; }
  };

  // Trackpad
  let lastTouch = null, lastScrollY = null, moved = false;
  const pad = $("trackpad");
  pad.addEventListener("touchstart", (e) => {
    if (e.touches.length === 2) { lastScrollY = (e.touches[0].clientY + e.touches[1].clientY) / 2; lastTouch = null; }
  }, { passive: true });
  pad.addEventListener("touchmove", (e) => {
    if (e.touches.length === 2 && lastScrollY !== null && canReachLaptop()) {
      const midY = (e.touches[0].clientY + e.touches[1].clientY) / 2;
      const dy = Math.round((midY - lastScrollY) / 18);
      if (Math.abs(dy) >= 1) { lastScrollY = midY; callCmd("input.mouse_scroll", { dy }).catch(() => {}); }
    }
  }, { passive: true });
  pad.addEventListener("touchend", () => { lastScrollY = null; }, { passive: true });
  pad.addEventListener("pointerdown", (e) => {
    if (!e.isPrimary) return;
    lastTouch = { x: e.clientX, y: e.clientY };
    moved = false;
    pad.setPointerCapture(e.pointerId);
  });
  pad.addEventListener("pointermove", (e) => {
    if (!lastTouch || !canReachLaptop()) return;
    const dx = Math.round((e.clientX - lastTouch.x) * 1.8);
    const dy = Math.round((e.clientY - lastTouch.y) * 1.8);
    if (Math.abs(dx) > 1 || Math.abs(dy) > 1) {
      moved = true;
      lastTouch = { x: e.clientX, y: e.clientY };
      callCmd("input.mouse_move", { dx, dy }).catch(() => {});
    }
  });
  pad.addEventListener("pointerup", () => {
    if (!moved && lastTouch && canReachLaptop()) callCmd("input.mouse_click", { button: "left" }).catch(() => {});
    lastTouch = null;
  });
  $("btn-lclick").onclick = safe(() => callCmd("input.mouse_click", { button: "left" }));
  $("btn-mclick").onclick = safe(() => callCmd("input.mouse_click", { button: "middle" }));
  $("btn-rclick").onclick = safe(() => callCmd("input.mouse_click", { button: "right" }));
  $("btn-type").onclick = safe(async () => {
    const text = $("kbd-input").value;
    if (!text) return;
    $("kbd-input").value = "";
    await callCmd("input.type_text", { text });
  });

  // Terminal
  const runTerm = async () => {
    const command = $("term-cmd").value.trim();
    if (!command) return;
    $("term-cmd").value = "";
    const out = $("term-out");
    out.textContent += `\n$ ${command}\n`;
    try {
      const res = await callCmd("terminal.exec", { command });
      out.textContent += (res.stdout || "") + (res.stderr || "") + (res.error ? `[blocked] ${res.error}\n` : "");
    } catch (e) { out.textContent += `[error] ${e.message}\n`; }
    out.scrollTop = out.scrollHeight;
  };
  $("btn-term-run").onclick = runTerm;
  $("term-cmd").onkeydown = (e) => { if (e.key === "Enter") runTerm(); };

  // Clipboard & files
  $("btn-clip-pull").onclick = safe(async () => { const r = await callCmd("clipboard.get"); $("clip-box").value = r.text || ""; });
  $("btn-clip-push").onclick = safe(() => callCmd("clipboard.set", { text: $("clip-box").value }));
  $("btn-files-refresh").onclick = safe(refreshFiles);
  $("btn-files-up").onclick = safe(async () => { state.cwd = state.cwd.split("/").slice(0, -1).join("/"); await refreshFiles(); });
  $("file-upload").onchange = safe(async (e) => {
    const f = e.target.files?.[0];
    if (!f) return;
    const buf = new Uint8Array(await f.arrayBuffer());
    let bin = "";
    for (let i = 0; i < buf.length; i++) bin += String.fromCharCode(buf[i]);
    const dest = state.cwd ? `${state.cwd}/${f.name}` : f.name;
    await callCmd("files.write_chunk", { path: dest, data_b64: btoa(bin), offset: 0, truncate: true });
    await refreshFiles();
  });

  // Settings
  document.querySelectorAll("#name-presets button").forEach((btn) => {
    btn.onclick = () => { $("cfg-name").value = btn.dataset.presetName; $("cfg-wake").value = btn.dataset.presetWake; };
  });
  $("cfg-followup").addEventListener("input", (e) => { $("cfg-followup-val").textContent = `${e.target.value}s`; });
  $("cfg-vad").addEventListener("input", (e) => { $("cfg-vad-val").textContent = `${Number(e.target.value).toFixed(2)}x`; });
  $("cfg-budget").addEventListener("input", (e) => { $("cfg-budget-val").textContent = `$${Number(e.target.value).toFixed(2)}`; });
  if ($("cfg-vp-thr")) {
    $("cfg-vp-thr").addEventListener("input", (e) => { $("cfg-vp-thr-val").textContent = Number(e.target.value).toFixed(2); });
  }
  const VP_PHRASES = [
    "Hey Cyrus, check my system status and open Google Chrome.",
    "Hey Cyrus, check my Docker containers and show listening ports.",
    "Hey Cyrus, mera Chrome open karo aur screen pe kya hai batao.",
    "Hey Cyrus, lower the volume slightly and check my battery level.",
    "Hey Cyrus, git status check karo aur latest logs dikhao.",
    "Good morning Cyrus, give me a quick summary of my laptop.",
  ];
  let vpPhraseIdx = 0;
  function renderVpPhrase() {
    const el = $("vp-prompt-text");
    if (el) el.textContent = `“${VP_PHRASES[vpPhraseIdx % VP_PHRASES.length]}”`;
  }
  renderVpPhrase();
  if ($("btn-vp-next-phrase")) {
    $("btn-vp-next-phrase").onclick = () => {
      vpPhraseIdx = (vpPhraseIdx + 1) % VP_PHRASES.length;
      renderVpPhrase();
    };
  }
  if ($("btn-vp-enroll")) {
    $("btn-vp-enroll").onclick = async () => {
      if (!IS_LOCALHOST) { $("vp-status").textContent = "Enroll from the laptop UI (localhost:8764)."; return; }
      $("btn-vp-enroll").disabled = true;
      let secLeft = 4;
      $("vp-status").textContent = `Recording (${secLeft}s)… Read the phrase above aloud now.`;
      const timer = setInterval(() => {
        secLeft -= 1;
        if (secLeft > 0) $("vp-status").textContent = `Recording (${secLeft}s)… Read the phrase above aloud now.`;
        else $("vp-status").textContent = "Processing voiceprint…";
      }, 1000);
      try {
        const res = await localApi("/api/local/voiceprint", { action: "enroll", seconds: 4.0, owner: USER_NAME });
        clearInterval(timer);
        if (res.ok) {
          vpPhraseIdx = (vpPhraseIdx + 1) % VP_PHRASES.length;
          renderVpPhrase();
          $("vp-status").textContent = `Saved sample #${res.sample_count}. Read the next phrase for even stronger accuracy.`;
        } else {
          $("vp-status").textContent = res.error || "Enrollment failed.";
        }
        await loadSettingsUI();
      } catch (e) {
        clearInterval(timer);
        $("vp-status").textContent = `Enrollment error: ${e.message}`;
      } finally {
        $("btn-vp-enroll").disabled = false;
      }
    };
  }
  if ($("btn-vp-clear")) {
    $("btn-vp-clear").onclick = async () => {
      if (!IS_LOCALHOST) return;
      await localApi("/api/local/voiceprint", { action: "clear" });
      $("vp-status").textContent = "Voiceprint cleared.";
      await loadSettingsUI();
    };
  }
  if ($("btn-llm-test")) {
    $("btn-llm-test").onclick = async () => {
      if (!IS_LOCALHOST) { $("llm-status").textContent = "Test from laptop UI (localhost:8764)."; return; }
      $("btn-llm-test").disabled = true;
      $("llm-status").textContent = "Sending test task to Local LLM…";
      try {
        const res = await localApi("/api/local/llm", {
          base_url: $("cfg-llm-url")?.value.trim() || "http://127.0.0.1:11434",
          model: $("cfg-llm-model")?.value.trim() || "",
          task: "Confirm in one short sentence that you are ready to handle delegated tasks for Cyrus.",
        });
        $("llm-status").textContent = res.ok
          ? `${res.model} (${res.duration_ms}ms, $0.00): ${res.reply}`
          : (res.error || "Local LLM test failed.");
        loadHarnessUI();
      } catch (e) {
        $("llm-status").textContent = `Error: ${e.message}`;
      } finally {
        $("btn-llm-test").disabled = false;
      }
    };
  }
  $("cfg-gcp-sa-file").onchange = async (e) => {
    const f = e.target.files?.[0];
    if (!f) return;
    $("cfg-gcp-sa-json").value = await f.text();
    $("cfg-status").textContent = `Loaded ${f.name}. Save to connect Google Cloud.`;
  };
  $("btn-save-cfg").onclick = async () => {
    const payload = {
      owner_name: $("cfg-owner-name") ? $("cfg-owner-name").value.trim() : "",
      assistant_name: $("cfg-name").value.trim() || "Cyrus",
      wake_word: $("cfg-wake").value.trim() || "hey cyrus",
      ai_provider: $("cfg-provider").value,
      tts_engine: $("cfg-tts-engine").value,
      tts_voice: $("cfg-tts-voice").value,
      stt_engine: $("cfg-stt-engine").value,
      stt_language: $("cfg-stt-lang").value,
      gcp_region: $("cfg-gcp-region").value,
      gcp_project_id: $("cfg-gcp-project").value.trim(),
      monthly_budget_usd: Number($("cfg-budget").value),
      followup_seconds: Number($("cfg-followup").value),
      vad_sensitivity: Number($("cfg-vad").value),
      voiceprint_enabled: $("cfg-vp-enabled") ? $("cfg-vp-enabled").checked : true,
      voiceprint_threshold: $("cfg-vp-thr") ? Number($("cfg-vp-thr").value) : 0.72,
      local_llm_enabled: $("cfg-llm-enabled") ? $("cfg-llm-enabled").checked : false,
      local_llm_url: $("cfg-llm-url") ? $("cfg-llm-url").value.trim() : "http://127.0.0.1:11434",
      local_llm_model: $("cfg-llm-model") ? $("cfg-llm-model").value.trim() : "",
      speak_replies: $("cfg-speak").checked,
      stt_free_tier_only: $("cfg-stt-free-only") ? $("cfg-stt-free-only").checked : true,
      screen_share_enabled: $("cfg-screen-share") ? $("cfg-screen-share").checked : true,
    };
    if ($("cfg-gcp-sa-json").value.trim()) payload.GCP_SERVICE_ACCOUNT_JSON = $("cfg-gcp-sa-json").value.trim();
    if ($("cfg-gemini-key").value.trim()) payload.GEMINI_API_KEY = $("cfg-gemini-key").value.trim();
    if ($("cfg-gcloud-key").value.trim()) payload.GOOGLE_CLOUD_API_KEY = $("cfg-gcloud-key").value.trim();
    if ($("cfg-anthropic-key").value.trim()) payload.ANTHROPIC_API_KEY = $("cfg-anthropic-key").value.trim();
    try {
      const res = state.session ? await sendCommand("config.set", payload) : IS_LOCALHOST ? await localApi("/api/local/config", payload) : null;
      if (res?.ok) {
        for (const id of ["cfg-gcp-sa-json", "cfg-gemini-key", "cfg-gcloud-key", "cfg-anthropic-key"]) $(id).value = "";
        $("cfg-status").textContent = "Saved. Changes are live.";
        await loadSettingsUI();
      } else {
        $("cfg-status").textContent = `Could not save: ${res?.error || "not connected"}`;
      }
    } catch (e) { $("cfg-status").textContent = `Could not save: ${e.message}`; }
  };
  $("btn-test-voice").onclick = async () => {
    $("cfg-status").textContent = "Playing a sample on the laptop…";
    const payload = {
      tts_engine: $("cfg-tts-engine").value,
      tts_voice: $("cfg-tts-voice").value,
      text: `Hey ${USER_NAME}, this is how I sound now. Ask me anything and I will keep listening for a follow-up.`,
    };
    try {
      const res = state.session ? await sendCommand("voice.test", payload) : IS_LOCALHOST ? await localApi("/api/local/test-voice", payload) : null;
      $("cfg-status").textContent = res?.ok ? `Played with ${res.engine_used}.` : "Not connected.";
    } catch (e) { $("cfg-status").textContent = `Could not play: ${e.message}`; }
  };
  $("btn-voice-log-refresh").onclick = loadVoiceHistoryUI;
  $("btn-harness-refresh").onclick = loadHarnessUI;
  if ($("btn-devops-refresh")) $("btn-devops-refresh").onclick = loadDevOpsUI;
}

function setGreeting() {
  const h = new Date().getHours();
  const part = h < 5 ? "Up late" : h < 12 ? "Good morning" : h < 17 ? "Good afternoon" : "Good evening";
  $("hero-greeting").textContent = `${part}, ${USER_NAME}`;
}

function refreshAll() {
  loadSettingsUI();
  loadVoiceHistoryUI();
  loadHarnessUI();
  loadDevOpsUI();
  loadAlerts();
  refreshVitals();
}

(async () => {
  await ensureIdentity();
  setGreeting();
  wireUI();
  startOrb();
  setOrbState("idle", "Ready when you are", idleCaption());
  if (IS_LOCALHOST) {
    setStatus("ok", "This laptop · local");
    refreshAll();
    startLocalHudSync();
  }
  setInterval(refreshVitals, 5000);
  setInterval(loadPermissionsUI, 3500);
  setInterval(setGreeting, 60000);
  if (state.laptop) await connect();
})();
