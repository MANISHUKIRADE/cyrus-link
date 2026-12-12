"""
Cyrus Long-Term Memory, Native SQLite Knowledge Graph, TTL Tool Cache,
and Self-Tracking Execution Harness.

Stores everything locally in ~/.config/pixel-gemini-bridge/cyrus_brain.sqlite:
- `memories`: durable user preferences, facts, habits, projects
- `graph_nodes` & `graph_edges`: Cyrus's own relational knowledge graph with
  multi-hop traversal, importance reinforcement, and prompt-aware recall
- `tool_cache`: TTL-based response cache for fast repeated lookups (disk, apps, browsers)
- `harness_runs`: execution ledger tracking every task, tool call, latency, cache hit & status
"""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .policy import PENDING_REQUEST_TTL_SECONDS


def estimate_ai_cost_usd(
    provider: str,
    model: str,
    input_tokens: int,
    output_tokens: int,
    cache_read_tokens: int = 0,
    cache_write_tokens: int = 0,
) -> float:
    """Estimate USD cost using official per-1M-token API pricing (Anthropic, Gemini, Local LLM)."""
    prov = (provider or "").lower()
    mod = (model or "").lower()
    if prov == "local_llm":
        return 0.0
    in_tok = max(0, int(input_tokens))
    in_m = in_tok / 1_000_000.0
    out_m = max(0, int(output_tokens)) / 1_000_000.0
    cr_m = max(0, int(cache_read_tokens)) / 1_000_000.0
    cw_m = max(0, int(cache_write_tokens)) / 1_000_000.0
    if prov == "claude" or "claude" in mod:
        if "opus" in mod:
            # Legacy Opus 4.1 / 4.0 / 3 were $15/$75; Opus 4.5 & 4.6 are $5/$25 (long >200k: $10/$37.50)
            if any(v in mod for v in ("opus-4-1", "opus-4-0", "opus-3", "3-opus")):
                return round(in_m * 15.0 + out_m * 75.0 + cr_m * 1.50 + cw_m * 18.75, 6)
            if in_tok > 200_000:
                return round(in_m * 10.0 + out_m * 37.5 + cr_m * 1.00 + cw_m * 12.50, 6)
            return round(in_m * 5.0 + out_m * 25.0 + cr_m * 0.50 + cw_m * 6.25, 6)
        if "haiku" in mod:
            # Historical accuracy only (Haiku 4.5: $1/$5; Haiku 3.5: $0.80/$4)
            if "3-5" in mod or "3.5" in mod:
                return round(in_m * 0.80 + out_m * 4.0 + cr_m * 0.08 + cw_m * 1.00, 6)
            return round(in_m * 1.0 + out_m * 5.0 + cr_m * 0.10 + cw_m * 1.25, 6)
        # Claude Sonnet 4.6 / 4.5 / 4: $3/$15 (long >200k: $6/$22.50)
        if in_tok > 200_000:
            return round(in_m * 6.0 + out_m * 22.5 + cr_m * 0.60 + cw_m * 7.50, 6)
        return round(in_m * 3.0 + out_m * 15.0 + cr_m * 0.30 + cw_m * 3.75, 6)
    if prov == "gemini" or "gemini" in mod:
        if "pro" in mod:
            return round(in_m * 1.25 + out_m * 10.0 + cr_m * 0.125, 6)
        # Gemini 2.5 Flash: $0.30/1M input, $2.50/1M output
        return round(in_m * 0.30 + out_m * 2.50 + cr_m * 0.03, 6)
    return 0.0

_STOP_WORDS = {
    "the", "a", "an", "is", "are", "was", "were", "be", "to", "of", "and", "or",
    "in", "on", "at", "for", "with", "my", "me", "i", "you", "your", "it", "this",
    "that", "what", "who", "how", "when", "where", "why", "do", "does", "did",
    "can", "could", "would", "should", "about", "tell", "show", "check", "please",
    "hey", "hi", "cyrus", "remember", "know",
}


def _slug(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "_", text.strip().lower()).strip("_")
    return s[:80] or "unknown"


class _BrainCipher:
    """AES-256-GCM field cipher for encrypting personal memories & episodes at rest.

    Uses the desktop Secret Service keyring (`secret-tool`) when available, with a
    `chmod 0600` local keyfile fallback in `config_dir/brain.key`.
    """

    PREFIX = "enc1:"

    def __init__(self, config_dir: Path) -> None:
        self.config_dir = config_dir
        self._key = self._load_or_create_key()
        self._aead = AESGCM(self._key)

    def _load_or_create_key(self) -> bytes:
        # 1. Try desktop Secret Service keyring when secret-tool is available and unlocked
        if shutil.which("secret-tool"):
            try:
                p = subprocess.run(
                    ["secret-tool", "lookup", "service", "cyrus-link", "key", "brain_db_key"],
                    capture_output=True,
                    text=True,
                    timeout=2.0,
                    check=False,
                )
                if p.returncode == 0 and p.stdout.strip():
                    raw = base64.urlsafe_b64decode(p.stdout.strip().encode("ascii"))
                    if len(raw) == 32:
                        return raw
            except Exception:
                pass
        # 2. Local chmod 0600 keyfile in config_dir
        self.config_dir.mkdir(parents=True, exist_ok=True)
        key_path = self.config_dir / "brain.key"
        if key_path.is_file():
            try:
                raw = base64.urlsafe_b64decode(key_path.read_text(encoding="utf-8").strip().encode("ascii"))
                if len(raw) == 32:
                    return raw
            except Exception:
                pass
        key = secrets.token_bytes(32)
        encoded = base64.urlsafe_b64encode(key).decode("ascii")
        tmp = key_path.with_suffix(".tmp")
        tmp.write_text(encoded, encoding="utf-8")
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, key_path)
        return key

    def encrypt(self, plaintext: str) -> str:
        if not plaintext or plaintext.startswith(self.PREFIX):
            return plaintext
        nonce = secrets.token_bytes(12)
        ct = self._aead.encrypt(nonce, plaintext.encode("utf-8"), None)
        return self.PREFIX + base64.urlsafe_b64encode(nonce + ct).decode("ascii")

    def decrypt(self, value: str) -> str:
        if not value or not value.startswith(self.PREFIX):
            return value
        try:
            blob = base64.urlsafe_b64decode(value[len(self.PREFIX):].encode("ascii"))
            nonce, ct = blob[:12], blob[12:]
            return self._aead.decrypt(nonce, ct, None).decode("utf-8")
        except Exception:
            return ""


class CyrusBrainStore:
    """SQLite-backed long-term memory (encrypted at rest), knowledge graph, TTL cache, and execution harness."""

    def __init__(self, config_dir: Path):
        self.config_dir = config_dir
        self.db_path = config_dir / "cyrus_brain.sqlite"
        self._cipher = _BrainCipher(config_dir)
        self._lock = threading.Lock()
        self._init_db()
        try:
            if self.db_path.is_file():
                os.chmod(self.db_path, 0o600)
        except OSError:
            pass

    def _connect(self) -> sqlite3.Connection:
        self.config_dir.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS memories (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    category TEXT NOT NULL DEFAULT 'general',
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS graph_nodes (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    node_type TEXT NOT NULL DEFAULT 'entity',
                    properties_json TEXT NOT NULL DEFAULT '{}',
                    importance REAL NOT NULL DEFAULT 1.0,
                    access_count INTEGER NOT NULL DEFAULT 1,
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS graph_edges (
                    id TEXT PRIMARY KEY,
                    source_id TEXT NOT NULL,
                    relation TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    weight REAL NOT NULL DEFAULT 1.0,
                    properties_json TEXT NOT NULL DEFAULT '{}',
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    FOREIGN KEY(source_id) REFERENCES graph_nodes(id) ON DELETE CASCADE,
                    FOREIGN KEY(target_id) REFERENCES graph_nodes(id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_graph_edges_src ON graph_edges(source_id);
                CREATE INDEX IF NOT EXISTS idx_graph_edges_tgt ON graph_edges(target_id);
                CREATE INDEX IF NOT EXISTS idx_graph_edges_rel ON graph_edges(relation);
                CREATE INDEX IF NOT EXISTS idx_graph_nodes_type ON graph_nodes(node_type);
                CREATE TABLE IF NOT EXISTS tool_cache (
                    cache_key TEXT PRIMARY KEY,
                    value_json TEXT NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS harness_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    session_key TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    prompt TEXT NOT NULL,
                    reply TEXT NOT NULL,
                    tools_json TEXT NOT NULL,
                    duration_ms INTEGER NOT NULL,
                    ok INTEGER NOT NULL,
                    cache_hits INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS ai_usage (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    month TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    model TEXT NOT NULL,
                    input_tokens INTEGER NOT NULL DEFAULT 0,
                    output_tokens INTEGER NOT NULL DEFAULT 0,
                    cache_read_tokens INTEGER NOT NULL DEFAULT 0,
                    estimated_usd REAL NOT NULL DEFAULT 0.0,
                    session_key TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_ai_usage_month ON ai_usage(month);
                CREATE TABLE IF NOT EXISTS permission_grants (
                    permission TEXT PRIMARY KEY,
                    mode TEXT NOT NULL DEFAULT 'always',
                    granted_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS permission_requests (
                    id TEXT PRIMARY KEY,
                    ts INTEGER NOT NULL,
                    permission TEXT NOT NULL,
                    action_summary TEXT NOT NULL,
                    tool_name TEXT NOT NULL DEFAULT '',
                    tool_args_json TEXT NOT NULL DEFAULT '{}',
                    status TEXT NOT NULL DEFAULT 'pending',
                    result_json TEXT NOT NULL DEFAULT '{}'
                );
                CREATE INDEX IF NOT EXISTS idx_perm_req_status ON permission_requests(status);
                CREATE TABLE IF NOT EXISTS scheduled_tasks (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    action_prompt TEXT NOT NULL DEFAULT '',
                    run_at INTEGER NOT NULL,
                    repeat_seconds INTEGER NOT NULL DEFAULT 0,
                    speak_notify INTEGER NOT NULL DEFAULT 1,
                    status TEXT NOT NULL DEFAULT 'pending',
                    last_run_at INTEGER NOT NULL DEFAULT 0,
                    last_result TEXT NOT NULL DEFAULT '',
                    created_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_tasks_due ON scheduled_tasks(status, run_at);
                CREATE TABLE IF NOT EXISTS conversation_episodes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    channel TEXT NOT NULL,
                    user_text TEXT NOT NULL,
                    reply_text TEXT NOT NULL,
                    tools_json TEXT NOT NULL DEFAULT '[]'
                );
                CREATE INDEX IF NOT EXISTS idx_episodes_ts ON conversation_episodes(ts);
                CREATE TABLE IF NOT EXISTS rl_feedback (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts INTEGER NOT NULL,
                    reward REAL NOT NULL,
                    source TEXT NOT NULL DEFAULT 'implicit',
                    context_tag TEXT NOT NULL DEFAULT 'general',
                    prompt TEXT NOT NULL DEFAULT '',
                    reply TEXT NOT NULL DEFAULT '',
                    tools_json TEXT NOT NULL DEFAULT '[]',
                    lesson TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_rl_feedback_ts ON rl_feedback(ts);
                CREATE TABLE IF NOT EXISTS rl_policies (
                    id TEXT PRIMARY KEY,
                    context_tag TEXT NOT NULL DEFAULT 'general',
                    rule_text TEXT NOT NULL,
                    q_score REAL NOT NULL DEFAULT 1.0,
                    positive_count INTEGER NOT NULL DEFAULT 0,
                    negative_count INTEGER NOT NULL DEFAULT 0,
                    updated_at INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_rl_policies_score ON rl_policies(q_score DESC);
                """
            )
            # Schema migration: ensure permission_grants has expires_at for expiring grants
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(permission_grants)").fetchall()}
            if "expires_at" not in cols:
                conn.execute("ALTER TABLE permission_grants ADD COLUMN expires_at INTEGER NOT NULL DEFAULT 0")
            self._migrate_encrypt_plaintext(conn)
        self.backfill_graph_if_empty()

    def _migrate_encrypt_plaintext(self, conn: sqlite3.Connection) -> None:
        """Idempotently encrypt any legacy plaintext rows in memories & conversation_episodes."""
        prefix = self._cipher.PREFIX
        migrated = 0
        for r in conn.execute("SELECT key, value FROM memories").fetchall():
            val = str(r["value"] or "")
            if val and not val.startswith(prefix):
                conn.execute("UPDATE memories SET value = ? WHERE key = ?", (self._cipher.encrypt(val), r["key"]))
                migrated += 1
        for r in conn.execute("SELECT id, user_text, reply_text FROM conversation_episodes").fetchall():
            u = str(r["user_text"] or "")
            rep = str(r["reply_text"] or "")
            if (u and not u.startswith(prefix)) or (rep and not rep.startswith(prefix)):
                conn.execute(
                    "UPDATE conversation_episodes SET user_text = ?, reply_text = ? WHERE id = ?",
                    (self._cipher.encrypt(u), self._cipher.encrypt(rep), r["id"]),
                )
                migrated += 1
        if migrated > 0:
            conn.commit()
            conn.execute("VACUUM")

    # --- Long-Term Key-Value Memory (synced into Knowledge Graph too!) ---
    def remember(self, key: str, value: str, category: str = "general") -> dict[str, Any]:
        clean_key = key.strip().lower()[:100]
        clean_val = value.strip()[:800]
        now = int(time.time())
        enc_val = self._cipher.encrypt(clean_val)
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO memories(key, value, category, updated_at) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value, category=excluded.category, updated_at=excluded.updated_at",
                (clean_key, enc_val, category[:40], now),
            )
        # Mirror non-sensitive preferences into the knowledge graph (never mirror personal/private/secret values in plaintext!)
        if clean_key and clean_val and category.strip().lower() not in ("personal", "private", "secret", "credential"):
            try:
                self.graph_upsert_fact(
                    subject="Sirus",
                    relation=clean_key.replace(" ", "_"),
                    target=clean_val[:160],
                    subject_type="person",
                    target_type=category[:40] or "preference",
                    properties={"source": "remember_fact", "category": category[:40]},
                )
            except Exception:
                pass
        return {"ok": True, "key": clean_key, "value": clean_val, "category": category}

    def recall(self, query: str = "", limit: int = 30) -> list[dict[str, Any]]:
        q = query.strip().lower()
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT key, value, category, updated_at FROM memories ORDER BY updated_at DESC LIMIT ?",
                (max(limit * 4, 100) if q else limit,),
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["value"] = self._cipher.decrypt(str(item.get("value") or ""))
            if q:
                hay = f"{item['key']} {item['value']} {item['category']}".lower()
                if q not in hay:
                    continue
            out.append(item)
            if len(out) >= limit:
                break
        return out

    def forget(self, key: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM memories WHERE key = ?", (key.strip().lower(),))
            return cur.rowcount > 0

    # --- Native SQLite Knowledge Graph Memory ---
    def _upsert_node_conn(
        self,
        conn: sqlite3.Connection,
        name: str,
        node_type: str = "entity",
        properties: dict[str, Any] | None = None,
        importance: float = 1.0,
    ) -> str:
        clean_name = name.strip()[:160]
        nid = _slug(clean_name)
        ntype = _slug(node_type or "entity")[:40]
        now = int(time.time())
        row = conn.execute(
            "SELECT properties_json, importance, access_count FROM graph_nodes WHERE id = ?",
            (nid,),
        ).fetchone()
        if row:
            merged = json.loads(row["properties_json"] or "{}")
            if properties:
                merged.update(properties)
            new_imp = min(10.0, max(float(row["importance"]), float(importance)) + 0.15)
            conn.execute(
                "UPDATE graph_nodes SET name=?, node_type=?, properties_json=?, importance=?, "
                "access_count=access_count+1, updated_at=? WHERE id=?",
                (clean_name, ntype, json.dumps(merged, separators=(",", ":")), new_imp, now, nid),
            )
        else:
            conn.execute(
                "INSERT INTO graph_nodes(id, name, node_type, properties_json, importance, access_count, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, 1, ?, ?)",
                (
                    nid,
                    clean_name,
                    ntype,
                    json.dumps(properties or {}, separators=(",", ":")),
                    max(0.1, float(importance)),
                    now,
                    now,
                ),
            )
        return nid

    def graph_upsert_fact(
        self,
        subject: str,
        relation: str,
        target: str,
        subject_type: str = "entity",
        target_type: str = "entity",
        properties: dict[str, Any] | None = None,
        weight: float = 1.0,
    ) -> dict[str, Any]:
        """Create or reinforce a directed knowledge graph triple: (subject) --[relation]--> (target)."""
        subj = subject.strip()[:160]
        tgt = target.strip()[:200]
        rel = _slug(relation or "related_to")[:60]
        if not subj or not tgt:
            return {"ok": False, "error": "subject and target are required"}
        now = int(time.time())
        with self._lock, self._connect() as conn:
            src_id = self._upsert_node_conn(conn, subj, subject_type)
            tgt_id = self._upsert_node_conn(conn, tgt, target_type)
            eid = f"{src_id}__{rel}__{tgt_id}"
            row = conn.execute(
                "SELECT weight, properties_json FROM graph_edges WHERE id = ?", (eid,)
            ).fetchone()
            if row:
                merged = json.loads(row["properties_json"] or "{}")
                if properties:
                    merged.update(properties)
                new_w = min(10.0, float(row["weight"]) + 0.35)
                conn.execute(
                    "UPDATE graph_edges SET weight=?, properties_json=?, updated_at=? WHERE id=?",
                    (new_w, json.dumps(merged, separators=(",", ":")), now, eid),
                )
            else:
                conn.execute(
                    "INSERT INTO graph_edges(id, source_id, relation, target_id, weight, properties_json, created_at, updated_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        eid,
                        src_id,
                        rel,
                        tgt_id,
                        max(0.1, float(weight)),
                        json.dumps(properties or {}, separators=(",", ":")),
                        now,
                        now,
                    ),
                )
        return {
            "ok": True,
            "edge_id": eid,
            "triple": f"{subj} --[{rel}]--> {tgt}",
            "subject_id": src_id,
            "target_id": tgt_id,
            "relation": rel,
        }

    def graph_delete_fact(self, subject: str, relation: str, target: str) -> bool:
        eid = f"{_slug(subject)}__{_slug(relation)}__{_slug(target)}"
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM graph_edges WHERE id = ?", (eid,))
            return cur.rowcount > 0

    def graph_query(self, query: str = "", depth: int = 2, limit: int = 24) -> dict[str, Any]:
        """Multi-hop BFS knowledge graph recall around matching entities/relations."""
        max_depth = max(1, min(3, int(depth)))
        max_edges = max(1, min(60, int(limit)))
        tokens = [
            t for t in re.findall(r"[a-z0-9_]+", query.lower())
            if len(t) >= 2 and t not in _STOP_WORDS
        ]

        with self._lock, self._connect() as conn:
            seed_ids: list[str] = []
            if tokens:
                for tok in tokens[:8]:
                    like = f"%{tok}%"
                    rows = conn.execute(
                        "SELECT id FROM graph_nodes WHERE lower(name) LIKE ? OR lower(node_type) LIKE ? "
                        "OR lower(properties_json) LIKE ? ORDER BY importance DESC, updated_at DESC LIMIT 6",
                        (like, like, like),
                    ).fetchall()
                    for r in rows:
                        if r["id"] not in seed_ids:
                            seed_ids.append(r["id"])
                    erows = conn.execute(
                        "SELECT source_id, target_id FROM graph_edges WHERE lower(relation) LIKE ? "
                        "ORDER BY weight DESC, updated_at DESC LIMIT 6",
                        (like,),
                    ).fetchall()
                    for er in erows:
                        for nid in (er["source_id"], er["target_id"]):
                            if nid not in seed_ids:
                                seed_ids.append(nid)
            else:
                rows = conn.execute(
                    "SELECT id FROM graph_nodes ORDER BY importance DESC, updated_at DESC LIMIT 8"
                ).fetchall()
                seed_ids = [r["id"] for r in rows]

            if not seed_ids:
                return {"ok": True, "nodes": [], "edges": [], "triples": []}

            visited_nodes: set[str] = set(seed_ids)
            queue: deque[tuple[str, int]] = deque((nid, 0) for nid in seed_ids)
            seen_edges: dict[str, dict[str, Any]] = {}

            while queue and len(seen_edges) < max_edges:
                cur_id, d = queue.popleft()
                if d >= max_depth:
                    continue
                erows = conn.execute(
                    "SELECT e.id, e.source_id, e.relation, e.target_id, e.weight, e.properties_json, e.updated_at, "
                    "ns.name AS source_name, ns.node_type AS source_type, "
                    "nt.name AS target_name, nt.node_type AS target_type "
                    "FROM graph_edges e "
                    "JOIN graph_nodes ns ON ns.id = e.source_id "
                    "JOIN graph_nodes nt ON nt.id = e.target_id "
                    "WHERE e.source_id = ? OR e.target_id = ? "
                    "ORDER BY e.weight DESC, e.updated_at DESC LIMIT 12",
                    (cur_id, cur_id),
                ).fetchall()
                for er in erows:
                    if er["id"] not in seen_edges:
                        seen_edges[er["id"]] = dict(er)
                    nxt = er["target_id"] if er["source_id"] == cur_id else er["source_id"]
                    if nxt not in visited_nodes:
                        visited_nodes.add(nxt)
                        queue.append((nxt, d + 1))

            placeholders = ",".join("?" for _ in visited_nodes)
            node_rows = conn.execute(
                f"SELECT id, name, node_type, properties_json, importance, access_count, updated_at "
                f"FROM graph_nodes WHERE id IN ({placeholders}) ORDER BY importance DESC, updated_at DESC",
                tuple(visited_nodes),
            ).fetchall()

            nodes = [
                {
                    "id": r["id"],
                    "name": r["name"],
                    "type": r["node_type"],
                    "properties": json.loads(r["properties_json"] or "{}"),
                    "importance": round(float(r["importance"]), 2),
                    "access_count": int(r["access_count"]),
                }
                for r in node_rows
            ]
            edges = [
                {
                    "id": e["id"],
                    "source": e["source_name"],
                    "source_type": e["source_type"],
                    "relation": e["relation"],
                    "target": e["target_name"],
                    "target_type": e["target_type"],
                    "weight": round(float(e["weight"]), 2),
                    "properties": json.loads(e["properties_json"] or "{}"),
                }
                for e in list(seen_edges.values())[:max_edges]
            ]
            triples = [f"{e['source']} ({e['source_type']}) --[{e['relation']}]--> {e['target']} ({e['target_type']})" for e in edges]
        return {"ok": True, "nodes": nodes, "edges": edges, "triples": triples}

    def graph_stats(self, limit: int = 12) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            n_count = conn.execute("SELECT COUNT(*) FROM graph_nodes").fetchone()[0]
            e_count = conn.execute("SELECT COUNT(*) FROM graph_edges").fetchone()[0]
            top_nodes = conn.execute(
                "SELECT id, name, node_type, importance, access_count FROM graph_nodes "
                "ORDER BY importance DESC, access_count DESC LIMIT ?",
                (limit,),
            ).fetchall()
            recent_edges = conn.execute(
                "SELECT ns.name AS source, e.relation, nt.name AS target, e.weight, e.updated_at "
                "FROM graph_edges e "
                "JOIN graph_nodes ns ON ns.id = e.source_id "
                "JOIN graph_nodes nt ON nt.id = e.target_id "
                "ORDER BY e.updated_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return {
            "nodes_count": int(n_count),
            "edges_count": int(e_count),
            "top_nodes": [dict(r) for r in top_nodes],
            "recent_edges": [dict(r) for r in recent_edges],
        }

    def prompt_context_block(self, limit: int = 18, query: str = "") -> str:
        """Build compact, prompt-relevant memory + knowledge graph context block."""
        sections: list[str] = []
        items = self.recall(limit=limit)
        if items:
            lines = [f"- {m['key']}: {m['value']}" for m in items]
            sections.append("Remembered facts & preferences:\n" + "\n".join(lines))

        # Inject 1-2 hop relevant graph triples (or top hubs if no query)
        graph_res = self.graph_query(query=query, depth=2, limit=12)
        if not graph_res["triples"] and query:
            graph_res = self.graph_query(query="", depth=1, limit=8)
        if graph_res["triples"]:
            sections.append("Knowledge graph relationships:\n" + "\n".join(f"- {t}" for t in graph_res["triples"][:12]))

        # Inject top reinforced RL behavioral policies learned from day-to-day conversations
        rl_rules = self.top_rl_policies(limit=8)
        if rl_rules:
            rl_lines = [
                f"- [{r['context_tag']} | Q={r['q_score']:+.1f}] {r['rule_text']}"
                for r in rl_rules
            ]
            sections.append(
                "Reinforcement-learned user habits & policies (ALWAYS follow these):\n" + "\n".join(rl_lines)
            )

        # Inject recent cross-channel conversation continuity (last 24h, up to 6 turns)
        recent_eps = self.recent_episodes(limit=6, max_age_seconds=86400)
        if recent_eps:
            ep_lines = [
                f"- [{e['channel']}] User: {e['user_text'][:140]} -> Cyrus: {e['reply_text'][:180]}"
                for e in recent_eps
            ]
            sections.append("Recent conversation continuity (across Voice, Web, and Pixel):\n" + "\n".join(ep_lines))

        return ("\n" + "\n\n".join(sections)) if sections else ""

    # --- Cross-Channel Episodic Memory & Auto-Graph Extraction ---
    def record_episode(
        self,
        channel: str,
        user_text: str,
        reply_text: str,
        tools: list[str] | None = None,
    ) -> None:
        u = user_text.strip()[:500]
        r = reply_text.strip()[:800]
        if not u or not r:
            return
        now = int(time.time())
        enc_u = self._cipher.encrypt(u)
        enc_r = self._cipher.encrypt(r)
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO conversation_episodes(ts, channel, user_text, reply_text, tools_json) "
                "VALUES (?, ?, ?, ?, ?)",
                (now, (channel or "chat")[:32], enc_u, enc_r, json.dumps(tools or [])),
            )
            conn.execute(
                "DELETE FROM conversation_episodes WHERE id NOT IN "
                "(SELECT id FROM conversation_episodes ORDER BY id DESC LIMIT 200)"
            )
        self.auto_extract_graph_facts(u)

    def recent_episodes(self, limit: int = 6, max_age_seconds: int = 86400) -> list[dict[str, Any]]:
        cutoff = int(time.time()) - max(60, int(max_age_seconds))
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT ts, channel, user_text, reply_text, tools_json FROM conversation_episodes "
                "WHERE ts >= ? ORDER BY id DESC LIMIT ?",
                (cutoff, max(1, min(20, int(limit)))),
            ).fetchall()
        # Return chronologically (oldest -> newest) so the LLM reads the natural flow
        out: list[dict[str, Any]] = []
        for r in reversed(rows):
            item = dict(r)
            item["user_text"] = self._cipher.decrypt(str(item.get("user_text") or ""))
            item["reply_text"] = self._cipher.decrypt(str(item.get("reply_text") or ""))
            out.append(item)
        return out

    def auto_extract_graph_facts(self, user_text: str) -> list[dict[str, Any]]:
        """Lightweight automatic fact/entity extraction so Cyrus builds its graph even without explicit tool calls."""
        text = user_text.strip()
        if len(text) < 8:
            return []
        patterns: list[tuple[str, str, str]] = [
            (r"\b(?:i'm|i am|im)\s+working\s+on\s+([A-Za-z0-9][A-Za-z0-9 _-]{1,40})", "works_on", "project"),
            (r"\bmy\s+project\s+(?:is\s+)?([A-Za-z0-9][A-Za-z0-9 _-]{1,40})", "works_on", "project"),
            (r"\bi\s+(?:prefer|like|love|use)\s+([A-Za-z0-9][A-Za-z0-9 ._-]{1,35})\s+(?:for|as|browser|editor|ide|music)", "prefers", "preference"),
            (r"\bmy\s+favorite\s+([a-z]{2,20})\s+is\s+([A-Za-z0-9][A-Za-z0-9 _-]{1,40})", "favorite", "preference"),
            (r"\bi\s+live\s+in\s+([A-Za-z][A-Za-z ]{1,35})", "lives_in", "location"),
            (r"\bmy\s+name\s+is\s+([A-Za-z][A-Za-z ]{1,30})", "named", "person"),
        ]
        extracted: list[dict[str, Any]] = []
        for pat, rel, ttype in patterns:
            m = re.search(pat, text, flags=re.IGNORECASE)
            if not m:
                continue
            if rel == "favorite" and m.lastindex and m.lastindex >= 2:
                rel_name = f"favorite_{_slug(m.group(1))}"
                target = m.group(2).strip(" .,!?")
            else:
                rel_name = rel
                target = m.group(1).strip(" .,!?")
            # Trim trailing filler clauses
            target = re.split(r"\b(?:and|but|so|because|right now|today)\b", target, maxsplit=1, flags=re.IGNORECASE)[0].strip()
            if len(target) >= 2:
                res = self.graph_upsert_fact(
                    subject="Sirus",
                    relation=rel_name,
                    target=target,
                    subject_type="person",
                    target_type=ttype,
                    properties={"source": "auto_extract"},
                )
                if res.get("ok"):
                    extracted.append(res)
        return extracted

    def backfill_graph_if_empty(self) -> int:
        """One-time automatic hydration of the Knowledge Graph from existing memories & past runs."""
        with self._lock, self._connect() as conn:
            edge_count = conn.execute("SELECT COUNT(*) FROM graph_edges").fetchone()[0]
            if edge_count > 0:
                return 0
            mem_rows = conn.execute("SELECT key, value, category FROM memories").fetchall()
            ep_rows = conn.execute("SELECT user_text FROM conversation_episodes ORDER BY id DESC LIMIT 60").fetchall()
            run_rows = conn.execute("SELECT prompt FROM harness_runs ORDER BY id DESC LIMIT 60").fetchall()

        added = 0
        for r in mem_rows:
            k = str(r["key"] or "").strip()
            v = str(r["value"] or "").strip()
            cat = str(r["category"] or "general").strip()
            if not k or not v:
                continue
            # Mirror top-level memory fact
            short_v = v.split(".")[0][:120].strip() or v[:120]
            res = self.graph_upsert_fact("Sirus", k.replace(" ", "_"), short_v, "person", cat or "preference")
            if res.get("ok"):
                added += 1
            # Extract named project ("called CyrusLink", "under the personal project") & components ("Includes ...")
            proj_m = re.search(r"\bcalled\s+([A-Za-z0-9_-]{2,32})", v, flags=re.IGNORECASE)
            proj_name = proj_m.group(1) if proj_m else ""
            if proj_name:
                self.graph_upsert_fact("Sirus", "works_on", proj_name, "person", "project")
                added += 1
                parent_m = re.search(r"\bunder\s+(?:the\s+)?([A-Za-z0-9_-]{2,40})\s+project", v, flags=re.IGNORECASE)
                if parent_m:
                    self.graph_upsert_fact(proj_name, "part_of", parent_m.group(1), "project", "project")
                    added += 1
                inc_m = re.search(r"\bincludes\s+([^.]+)", v, flags=re.IGNORECASE)
                if inc_m:
                    raw_items = re.split(r",\s*|\s+and\s+", inc_m.group(1))
                    for item in raw_items[:10]:
                        comp = re.sub(r"^(?:a|an|the)\s+", "", item.strip(" ."), flags=re.IGNORECASE).strip()
                        if len(comp) >= 2:
                            self.graph_upsert_fact(proj_name, "includes", comp[:60], "project", "component")
                            added += 1

        for row in list(ep_rows) + list(run_rows):
            txt = str(row[0] or "")
            if txt:
                added += len(self.auto_extract_graph_facts(txt))
        return added

    # --- TTL Cache ---
    def cache_get(self, cache_key: str) -> Any | None:
        now = time.time()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT value_json, expires_at FROM tool_cache WHERE cache_key = ?",
                (cache_key,),
            ).fetchone()
            if not row:
                return None
            if float(row["expires_at"]) < now:
                conn.execute("DELETE FROM tool_cache WHERE cache_key = ?", (cache_key,))
                return None
            return json.loads(row["value_json"])

    def cache_set(self, cache_key: str, value: Any, ttl_seconds: float = 180.0) -> None:
        exp = time.time() + max(5.0, float(ttl_seconds))
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO tool_cache(cache_key, value_json, expires_at) VALUES (?, ?, ?) "
                "ON CONFLICT(cache_key) DO UPDATE SET value_json=excluded.value_json, expires_at=excluded.expires_at",
                (cache_key, json.dumps(value, separators=(",", ":")), exp),
            )

    def cache_clear(self) -> int:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM tool_cache")
            return cur.rowcount

    # --- Harness Execution Tracker ---
    def record_run(
        self,
        session_key: str,
        provider: str,
        prompt: str,
        reply: str,
        tools: list[str],
        duration_ms: int,
        ok: bool,
        cache_hits: int = 0,
    ) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO harness_runs(ts, session_key, provider, prompt, reply, tools_json, duration_ms, ok, cache_hits) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    int(time.time()),
                    session_key[:64],
                    provider[:32],
                    prompt[:500],
                    reply[:800],
                    json.dumps(tools),
                    int(duration_ms),
                    1 if ok else 0,
                    int(cache_hits),
                ),
            )
            conn.execute(
                "DELETE FROM harness_runs WHERE id NOT IN (SELECT id FROM harness_runs ORDER BY id DESC LIMIT 500)"
            )

    def harness_summary(self, limit: int = 15) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            agg = conn.execute(
                "SELECT COUNT(*) AS total, SUM(ok) AS ok_count, AVG(duration_ms) AS avg_ms, "
                "SUM(cache_hits) AS total_cache_hits FROM harness_runs"
            ).fetchone()
            recent = conn.execute(
                "SELECT ts, session_key, provider, prompt, tools_json, duration_ms, ok, cache_hits "
                "FROM harness_runs ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
            mem_count = conn.execute("SELECT COUNT(*) FROM memories").fetchone()[0]
            cache_count = conn.execute(
                "SELECT COUNT(*) FROM tool_cache WHERE expires_at > ?", (time.time(),)
            ).fetchone()[0]
        gstats = self.graph_stats(limit=10)
        usage = self.ai_usage_summary()
        perms = self.list_permissions()
        return {
            "ok": True,
            "total_runs": int(agg["total"] or 0),
            "success_runs": int(agg["ok_count"] or 0),
            "avg_duration_ms": round(float(agg["avg_ms"] or 0.0), 1),
            "total_cache_hits": int(agg["total_cache_hits"] or 0),
            "memories_count": int(mem_count),
            "graph_nodes_count": gstats["nodes_count"],
            "graph_edges_count": gstats["edges_count"],
            "graph": gstats,
            "ai_usage": usage,
            "rl": self.rl_summary(limit=8),
            "pending_permissions_count": len(perms["pending"]),
            "active_cache_entries": int(cache_count),
            "recent_runs": [
                {
                    "ts": r["ts"],
                    "provider": r["provider"],
                    "prompt": r["prompt"],
                    "tools": json.loads(r["tools_json"]),
                    "duration_ms": r["duration_ms"],
                    "ok": bool(r["ok"]),
                    "cache_hits": r["cache_hits"],
                }
                for r in recent
            ],
        }

    # --- Claude / Gemini / Local LLM Usage Tracking ---
    def record_ai_usage(
        self,
        provider: str,
        model: str,
        input_tokens: int,
        output_tokens: int,
        cache_read_tokens: int = 0,
        session_key: str = "",
        cache_write_tokens: int = 0,
    ) -> dict[str, Any]:
        now = int(time.time())
        month = datetime.now(timezone.utc).strftime("%Y-%m")
        est = estimate_ai_cost_usd(
            provider,
            model,
            input_tokens,
            output_tokens,
            cache_read_tokens=cache_read_tokens,
            cache_write_tokens=cache_write_tokens,
        )
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO ai_usage(ts, month, provider, model, input_tokens, output_tokens, cache_read_tokens, estimated_usd, session_key) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    now,
                    month,
                    provider[:32],
                    model[:80],
                    max(0, int(input_tokens)),
                    max(0, int(output_tokens)),
                    max(0, int(cache_read_tokens)),
                    est,
                    session_key[:64],
                ),
            )
            conn.execute(
                "DELETE FROM ai_usage WHERE id NOT IN (SELECT id FROM ai_usage ORDER BY id DESC LIMIT 2000)"
            )
        return {"ok": True, "estimated_usd": est, "month": month}

    def ai_usage_summary(self, month: str | None = None) -> dict[str, Any]:
        m = month or datetime.now(timezone.utc).strftime("%Y-%m")
        day_start = int(time.time()) - 86400
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT provider, COUNT(*) AS calls, SUM(input_tokens) AS in_tok, "
                "SUM(output_tokens) AS out_tok, SUM(cache_read_tokens) AS cache_tok, "
                "SUM(estimated_usd) AS usd FROM ai_usage WHERE month = ? GROUP BY provider",
                (m,),
            ).fetchall()
            model_rows = conn.execute(
                "SELECT model, COUNT(*) AS calls, SUM(input_tokens) AS in_tok, "
                "SUM(output_tokens) AS out_tok, SUM(estimated_usd) AS usd "
                "FROM ai_usage WHERE month = ? GROUP BY model ORDER BY usd DESC",
                (m,),
            ).fetchall()
            today_row = conn.execute(
                "SELECT COUNT(*) AS calls, SUM(input_tokens + output_tokens) AS tokens, "
                "SUM(estimated_usd) AS usd FROM ai_usage WHERE ts >= ?",
                (day_start,),
            ).fetchone()
        by_provider: dict[str, dict[str, Any]] = {}
        by_model: dict[str, dict[str, Any]] = {}
        for mr in model_rows:
            by_model[str(mr["model"])] = {
                "calls": int(mr["calls"] or 0),
                "input_tokens": int(mr["in_tok"] or 0),
                "output_tokens": int(mr["out_tok"] or 0),
                "estimated_usd": round(float(mr["usd"] or 0.0), 4),
            }
        total_usd = 0.0
        total_in = 0
        total_out = 0
        local_saved_usd = 0.0
        for r in rows:
            p = str(r["provider"])
            in_t = int(r["in_tok"] or 0)
            out_t = int(r["out_tok"] or 0)
            usd = round(float(r["usd"] or 0.0), 4)
            by_provider[p] = {
                "calls": int(r["calls"] or 0),
                "input_tokens": in_t,
                "output_tokens": out_t,
                "cache_read_tokens": int(r["cache_tok"] or 0),
                "estimated_usd": usd,
            }
            total_usd += usd
            total_in += in_t
            total_out += out_t
            if p == "local_llm":
                local_saved_usd += estimate_ai_cost_usd("claude", "claude-sonnet-4-6", in_t, out_t)
        return {
            "ok": True,
            "month": m,
            "total_usd": round(total_usd, 4),
            "total_input_tokens": total_in,
            "total_output_tokens": total_out,
            "local_llm_saved_usd": round(local_saved_usd, 4),
            "last_24h": {
                "calls": int(today_row["calls"] or 0),
                "tokens": int(today_row["tokens"] or 0),
                "estimated_usd": round(float(today_row["usd"] or 0.0), 4),
            },
            "by_provider": by_provider,
            "by_model": by_model,
        }

    # --- Action-First Permission Requests & Grants ---
    def is_permission_granted(self, permission: str) -> bool:
        perm = _slug(permission)
        now = int(time.time())
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT mode, expires_at FROM permission_grants WHERE permission = ?", (perm,)
            ).fetchone()
            if not row:
                return False
            exp = int(row["expires_at"] or 0)
            if exp > 0 and exp <= now:
                conn.execute("DELETE FROM permission_grants WHERE permission = ?", (perm,))
                return False
            return row["mode"] in ("always", "timed")

    def create_permission_request(
        self,
        permission: str,
        action_summary: str,
        tool_name: str = "",
        tool_args: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        perm = _slug(permission)
        now = int(time.time())
        already = self.is_permission_granted(perm)
        status = "auto_approved" if already else "pending"
        with self._lock, self._connect() as conn:
            # De-duplicate: reuse existing pending request for the same permission instead of stacking!
            if not already:
                existing = conn.execute(
                    "SELECT id FROM permission_requests WHERE permission = ? AND status = 'pending' ORDER BY ts DESC LIMIT 1",
                    (perm,),
                ).fetchone()
                if existing:
                    req_id = str(existing["id"])
                    conn.execute(
                        "UPDATE permission_requests SET ts=?, action_summary=?, tool_name=?, tool_args_json=? WHERE id=?",
                        (
                            now,
                            action_summary.strip()[:260],
                            tool_name.strip()[:80],
                            json.dumps(tool_args or {}, separators=(",", ":")),
                            req_id,
                        ),
                    )
                    return {
                        "ok": True,
                        "id": req_id,
                        "permission": perm,
                        "action_summary": action_summary.strip()[:260],
                        "tool_name": tool_name.strip()[:80],
                        "tool_args": tool_args or {},
                        "status": "pending",
                        "already_granted": False,
                    }
            req_id = f"perm_{secrets.token_hex(4)}"
            conn.execute(
                "INSERT INTO permission_requests(id, ts, permission, action_summary, tool_name, tool_args_json, status) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    req_id,
                    now,
                    perm,
                    action_summary.strip()[:260],
                    tool_name.strip()[:80],
                    json.dumps(tool_args or {}, separators=(",", ":")),
                    status,
                ),
            )
            conn.execute(
                "DELETE FROM permission_requests WHERE id NOT IN (SELECT id FROM permission_requests ORDER BY ts DESC LIMIT 100)"
            )
        return {
            "ok": True,
            "id": req_id,
            "permission": perm,
            "action_summary": action_summary.strip()[:260],
            "tool_name": tool_name.strip()[:80],
            "tool_args": tool_args or {},
            "status": status,
            "already_granted": already,
        }

    def get_permission_request(self, req_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM permission_requests WHERE id = ?", (req_id,)
            ).fetchone()
            if not row:
                return None
            return {
                "id": row["id"],
                "ts": row["ts"],
                "permission": row["permission"],
                "action_summary": row["action_summary"],
                "tool_name": row["tool_name"],
                "tool_args": json.loads(row["tool_args_json"] or "{}"),
                "status": row["status"],
                "result": json.loads(row["result_json"] or "{}"),
            }

    def resolve_permission_request(
        self,
        req_id: str,
        decision: str,
        remember_always: bool = False,
        result: dict[str, Any] | None = None,
        ttl_seconds: int = 0,
    ) -> dict[str, Any]:
        req = self.get_permission_request(req_id)
        if not req:
            return {"ok": False, "error": "Permission request not found"}
        status = "approved" if decision == "approve" else "denied"
        now = int(time.time())
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE permission_requests SET status = ?, result_json = ? WHERE id = ?",
                (status, json.dumps(result or {}, separators=(",", ":")), req_id),
            )
            if decision == "approve" and remember_always:
                conn.execute(
                    "INSERT INTO permission_grants(permission, mode, granted_at, expires_at) VALUES (?, 'always', ?, 0) "
                    "ON CONFLICT(permission) DO UPDATE SET mode='always', granted_at=excluded.granted_at, expires_at=0",
                    (req["permission"], now),
                )
            elif decision == "approve" and ttl_seconds > 0:
                exp = now + int(ttl_seconds)
                conn.execute(
                    "INSERT INTO permission_grants(permission, mode, granted_at, expires_at) VALUES (?, 'timed', ?, ?) "
                    "ON CONFLICT(permission) DO UPDATE SET mode='timed', granted_at=excluded.granted_at, expires_at=excluded.expires_at",
                    (req["permission"], now, exp),
                )
        return {"ok": True, "id": req_id, "permission": req["permission"], "status": status, "result": result or {}}

    def revoke_permission_grant(self, permission: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM permission_grants WHERE permission = ?", (_slug(permission),))
            return cur.rowcount > 0

    def list_permissions(self) -> dict[str, Any]:
        now = int(time.time())
        stale_cutoff = now - PENDING_REQUEST_TTL_SECONDS
        with self._lock, self._connect() as conn:
            # Automatically expire stale pending permission requests (prevents accidental late approvals)
            conn.execute(
                "UPDATE permission_requests SET status = 'expired' WHERE status = 'pending' AND ts < ?",
                (stale_cutoff,),
            )
            # Prune expired timed grants
            conn.execute(
                "DELETE FROM permission_grants WHERE expires_at > 0 AND expires_at <= ?",
                (now,),
            )
            p_rows = conn.execute(
                "SELECT * FROM permission_requests WHERE status = 'pending' ORDER BY ts DESC LIMIT 20"
            ).fetchall()
            g_rows = conn.execute(
                "SELECT permission, mode, granted_at, expires_at FROM permission_grants ORDER BY granted_at DESC"
            ).fetchall()
        pending = [
            {
                "id": r["id"],
                "ts": r["ts"],
                "permission": r["permission"],
                "action_summary": r["action_summary"],
                "tool_name": r["tool_name"],
                "tool_args": json.loads(r["tool_args_json"] or "{}"),
                "status": r["status"],
            }
            for r in p_rows
        ]
        return {"ok": True, "pending": pending, "grants": [dict(r) for r in g_rows]}

    # --- Scheduled Tasks & Voice/Text Reminders ---
    def create_task(
        self,
        title: str,
        delay_seconds: int = 0,
        run_at: int | None = None,
        repeat_seconds: int = 0,
        action_prompt: str = "",
        speak_notify: bool = True,
    ) -> dict[str, Any]:
        clean_title = title.strip()[:200]
        if not clean_title:
            return {"ok": False, "error": "Task title is required"}
        now = int(time.time())
        due = int(run_at) if run_at is not None else now + max(5, int(delay_seconds))
        rep = max(0, int(repeat_seconds))
        tid = f"task_{secrets.token_hex(4)}"
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO scheduled_tasks(id, title, action_prompt, run_at, repeat_seconds, speak_notify, status, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)",
                (tid, clean_title, action_prompt.strip()[:500], due, rep, 1 if speak_notify else 0, now),
            )
        return {
            "ok": True,
            "id": tid,
            "title": clean_title,
            "action_prompt": action_prompt.strip()[:500],
            "run_at": due,
            "in_seconds": max(0, due - now),
            "repeat_seconds": rep,
            "speak_notify": bool(speak_notify),
        }

    def list_tasks(self, include_done: bool = False) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if include_done:
                rows = conn.execute(
                    "SELECT * FROM scheduled_tasks ORDER BY run_at ASC LIMIT 50"
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM scheduled_tasks WHERE status = 'pending' ORDER BY run_at ASC LIMIT 50"
                ).fetchall()
        return [
            {
                "id": r["id"],
                "title": r["title"],
                "action_prompt": r["action_prompt"],
                "run_at": int(r["run_at"]),
                "repeat_seconds": int(r["repeat_seconds"]),
                "speak_notify": bool(r["speak_notify"]),
                "status": r["status"],
                "last_run_at": int(r["last_run_at"]),
                "last_result": r["last_result"],
            }
            for r in rows
        ]

    def cancel_task(self, task_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("UPDATE scheduled_tasks SET status = 'cancelled' WHERE id = ?", (task_id.strip(),))
            return cur.rowcount > 0

    def get_due_tasks(self, now: int | None = None) -> list[dict[str, Any]]:
        ts = int(now if now is not None else time.time())
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM scheduled_tasks WHERE status = 'pending' AND run_at <= ? ORDER BY run_at ASC LIMIT 10",
                (ts,),
            ).fetchall()
        return [
            {
                "id": r["id"],
                "title": r["title"],
                "action_prompt": r["action_prompt"],
                "run_at": int(r["run_at"]),
                "repeat_seconds": int(r["repeat_seconds"]),
                "speak_notify": bool(r["speak_notify"]),
            }
            for r in rows
        ]

    def mark_task_executed(self, task_id: str, result_text: str = "") -> None:
        now = int(time.time())
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT repeat_seconds FROM scheduled_tasks WHERE id = ?", (task_id,)
            ).fetchone()
            if not row:
                return
            rep = int(row["repeat_seconds"] or 0)
            if rep > 0:
                conn.execute(
                    "UPDATE scheduled_tasks SET run_at = ?, last_run_at = ?, last_result = ? WHERE id = ?",
                    (now + rep, now, result_text[:600], task_id),
                )
            else:
                conn.execute(
                    "UPDATE scheduled_tasks SET status = 'done', last_run_at = ?, last_result = ? WHERE id = ?",
                    (now, result_text[:600], task_id),
                )

    # --- Reinforcement Learning (RL) & Continuous Day-to-Day Habit Engine ---
    def record_rl_feedback(
        self,
        reward: float,
        prompt: str = "",
        reply: str = "",
        tools: list[str] | None = None,
        lesson: str = "",
        context_tag: str = "general",
        source: str = "explicit",
    ) -> dict[str, Any]:
        """Record a reward (+1.0 positive, -1.0 negative/correction) and update Q-scored behavioral policies."""
        now = int(time.time())
        r_val = max(-2.0, min(2.0, float(reward)))
        tag = _slug(context_tag or "general")[:32] or "general"
        clean_lesson = lesson.strip()[:260]
        tools_list = [str(t) for t in (tools or []) if t]

        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO rl_feedback(ts, reward, source, context_tag, prompt, reply, tools_json, lesson) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    now,
                    r_val,
                    (source or "explicit")[:32],
                    tag,
                    prompt.strip()[:400],
                    reply.strip()[:500],
                    json.dumps(tools_list),
                    clean_lesson,
                ),
            )
            conn.execute(
                "DELETE FROM rl_feedback WHERE id NOT IN (SELECT id FROM rl_feedback ORDER BY id DESC LIMIT 1000)"
            )

            policy_id = ""
            new_q = None
            if clean_lesson:
                policy_id = f"{tag}:{_slug(clean_lesson)[:64]}"
                row = conn.execute(
                    "SELECT q_score, positive_count, negative_count FROM rl_policies WHERE id = ?",
                    (policy_id,),
                ).fetchone()
                # If a correction teaches a POSITIVE rule ("Always do X"), reward the new rule positively (+1.0)
                policy_delta = abs(r_val) if (r_val < 0 and source in ("verbal_correction", "explicit_lesson")) else r_val
                if row:
                    old_q = float(row["q_score"])
                    new_q = round(max(-5.0, min(10.0, old_q + 0.65 * policy_delta)), 2)
                    pos = int(row["positive_count"]) + (1 if r_val > 0 else 0)
                    neg = int(row["negative_count"]) + (1 if r_val < 0 else 0)
                    conn.execute(
                        "UPDATE rl_policies SET rule_text = ?, q_score = ?, positive_count = ?, "
                        "negative_count = ?, updated_at = ? WHERE id = ?",
                        (clean_lesson, new_q, pos, neg, now, policy_id),
                    )
                else:
                    new_q = round(max(-5.0, min(10.0, policy_delta if policy_delta != 0 else 1.0)), 2)
                    pos = 1 if r_val > 0 else 0
                    neg = 1 if r_val < 0 else 0
                    conn.execute(
                        "INSERT INTO rl_policies(id, context_tag, rule_text, q_score, positive_count, negative_count, updated_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (policy_id, tag, clean_lesson, new_q, pos, neg, now),
                    )
            elif tools_list:
                # Reinforce tool-choice habit based on thumbs-up / thumbs-down
                tool_summary = f"For similar requests, tool path ({', '.join(tools_list[:3])}) worked {'well' if r_val > 0 else 'poorly'}."
                policy_id = f"tools:{_slug('_'.join(tools_list[:3]))[:56]}"
                row = conn.execute(
                    "SELECT q_score, positive_count, negative_count FROM rl_policies WHERE id = ?",
                    (policy_id,),
                ).fetchone()
                if row:
                    old_q = float(row["q_score"])
                    new_q = round(max(-5.0, min(10.0, old_q + 0.5 * r_val)), 2)
                    conn.execute(
                        "UPDATE rl_policies SET q_score = ?, positive_count = ?, negative_count = ?, updated_at = ? WHERE id = ?",
                        (
                            new_q,
                            int(row["positive_count"]) + (1 if r_val > 0 else 0),
                            int(row["negative_count"]) + (1 if r_val < 0 else 0),
                            now,
                            policy_id,
                        ),
                    )
                elif r_val > 0:
                    new_q = round(r_val, 2)
                    conn.execute(
                        "INSERT INTO rl_policies(id, context_tag, rule_text, q_score, positive_count, negative_count, updated_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (policy_id, "tools", tool_summary, new_q, 1, 0, now),
                    )

        return {"ok": True, "reward": r_val, "policy_id": policy_id, "q_score": new_q, "lesson": clean_lesson}

    def learn_from_user_turn(self, user_text: str) -> dict[str, Any] | None:
        """Automatically detect verbal praise, corrections, or standing rules from day-to-day conversation."""
        text = user_text.strip()
        if len(text) < 3:
            return None
        low = text.lower()
        recent = self.recent_episodes(limit=1, max_age_seconds=900)
        prev = recent[-1] if recent else None
        prev_tools = json.loads(prev["tools_json"]) if (prev and prev.get("tools_json")) else []

        # 1. Explicit standing preference / correction rules ("always ...", "never ...", "remember to ...", "don't ...")
        correction_patterns = [
            (r"\b(?:always|from now on|make sure you|remember to)\s+(.{6,160})", "preference"),
            (r"\b(?:never|don'?t ever|stop)\s+(.{6,140})", "correction"),
            (r"\b(?:no,?\s+|wrong,?\s+|not\s+[a-z0-9_-]+,?\s+)(?:use|open|do|try|prefer)\s+(.{4,140})", "correction"),
            (r"\b(?:too long|be shorter|keep it brief|shorter replies|more concise)\b", "style"),
            (r"\b(?:more detail|be more detailed|explain more|longer answer)\b", "style"),
        ]
        for pat, tag in correction_patterns:
            m = re.search(pat, text, flags=re.IGNORECASE)
            if not m:
                continue
            if tag == "style":
                if any(w in low for w in ("short", "brief", "concise", "too long")):
                    lesson = "Keep replies extra concise and brief (1 to 2 crisp sentences)."
                else:
                    lesson = "Provide more technical detail when explaining answers."
                return self.record_rl_feedback(
                    reward=-1.0,
                    prompt=prev["user_text"] if prev else text,
                    reply=prev["reply_text"] if prev else "",
                    tools=prev_tools,
                    lesson=lesson,
                    context_tag="style",
                    source="verbal_correction",
                )
            clause = m.group(0).strip(" .!?")
            lesson = clause[0].upper() + clause[1:]
            return self.record_rl_feedback(
                reward=-1.0 if tag == "correction" else 1.0,
                prompt=prev["user_text"] if prev else text,
                reply=prev["reply_text"] if prev else "",
                tools=prev_tools,
                lesson=lesson,
                context_tag=tag,
                source="verbal_correction" if tag == "correction" else "verbal_preference",
            )

        # 2. Verbal positive reinforcement on the immediately preceding turn
        praise_words = (
            "perfect", "awesome", "great job", "good job", "spot on", "exactly",
            "love that", "love it", "nice job", "well done", "nailed it", "super helpful",
        )
        if prev and len(text.split()) <= 10 and any(w in low for w in praise_words):
            return self.record_rl_feedback(
                reward=1.0,
                prompt=prev["user_text"],
                reply=prev["reply_text"],
                tools=prev_tools,
                lesson="",
                context_tag="reinforcement",
                source="verbal_praise",
            )
        return None

    def top_rl_policies(self, limit: int = 8) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT id, context_tag, rule_text, q_score, positive_count, negative_count, updated_at "
                "FROM rl_policies WHERE q_score > 0.0 ORDER BY q_score DESC, updated_at DESC LIMIT ?",
                (max(1, min(30, int(limit))),),
            ).fetchall()
        return [dict(r) for r in rows]

    def delete_rl_policy(self, policy_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM rl_policies WHERE id = ?", (policy_id.strip(),))
            return cur.rowcount > 0

    def rl_summary(self, limit: int = 12) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            agg = conn.execute(
                "SELECT COUNT(*) AS total, "
                "SUM(CASE WHEN reward > 0 THEN 1 ELSE 0 END) AS pos, "
                "SUM(CASE WHEN reward < 0 THEN 1 ELSE 0 END) AS neg, "
                "AVG(reward) AS avg_reward FROM rl_feedback"
            ).fetchone()
            policies = conn.execute(
                "SELECT id, context_tag, rule_text, q_score, positive_count, negative_count, updated_at "
                "FROM rl_policies ORDER BY q_score DESC, updated_at DESC LIMIT ?",
                (max(1, min(30, int(limit))),),
            ).fetchall()
        return {
            "ok": True,
            "total_signals": int(agg["total"] or 0),
            "positive_signals": int(agg["pos"] or 0),
            "negative_signals": int(agg["neg"] or 0),
            "avg_reward": round(float(agg["avg_reward"] or 0.0), 2),
            "policies_count": len(policies),
            "policies": [dict(r) for r in policies],
        }
