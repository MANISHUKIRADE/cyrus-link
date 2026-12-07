"""
Lightweight JSON-RPC 2.0 Stdio MCP Client Bridge for Cyrus.

Reads ~/.config/pixel-gemini-bridge/mcp_servers.json in standard MCP format:
{
  "mcpServers": {
    "chrome-devtools": { "command": "npx", "args": ["-y", "chrome-devtools-mcp@latest"] },
    "filesystem":      { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/home/user"] }
  }
}

Discovers tools lazily and exposes them to Claude/Gemini as `mcp__<server>__<tool>`.
"""

from __future__ import annotations

import json
import os
import py_compile
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path
from typing import Any


def _detect_chrome_executable() -> str:
    for cand in ("google-chrome", "google-chrome-stable"):
        found = shutil.which(cand)
        if found:
            return found
    for fp in (
        Path.home() / ".local/share/flatpak/exports/bin/com.google.Chrome",
        Path("/var/lib/flatpak/exports/bin/com.google.Chrome"),
        Path("/opt/google/chrome/chrome"),
    ):
        if fp.is_file() and os.access(fp, os.X_OK):
            return str(fp)
    for cand in ("chromium-browser", "chromium", "brave-browser"):
        found = shutil.which(cand)
        if found:
            return found
    return ""


_UNSAFE_MCP_CODE_PATTERNS = (
    r"rm\s+-rf\s+/(?:[\s'\";]|$)",
    r"\bmkfs\b",
    r"\bdd\s+if=",
    r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;",
)


class StdioMcpConnection:
    """Minimal JSON-RPC 2.0 over stdio client for a single local MCP server."""

    def __init__(self, name: str, command: str, args: list[str], env: dict[str, str] | None = None):
        self.name = name
        self.command = command
        self.args = args
        self.env = env or {}
        self._proc: subprocess.Popen[str] | None = None
        self._lock = threading.Lock()
        self._req_id = 1
        self._tools: list[dict[str, Any]] = []

    def _ensure_started(self) -> None:
        if self._proc and self._proc.poll() is None:
            return
        full_env = {**os.environ, **self.env}
        self._proc = subprocess.Popen(
            [self.command, *self.args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            env=full_env,
        )
        self._rpc(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "cyrus-laptop-assistant", "version": "1.0.0"},
            },
        )
        self._notify("notifications/initialized", {})

    def _notify(self, method: str, params: dict[str, Any]) -> None:
        assert self._proc and self._proc.stdin
        msg = {"jsonrpc": "2.0", "method": method, "params": params}
        self._proc.stdin.write(json.dumps(msg) + "\n")
        self._proc.stdin.flush()

    def _rpc(self, method: str, params: dict[str, Any]) -> dict[str, Any]:
        assert self._proc and self._proc.stdin and self._proc.stdout
        rid = self._req_id
        self._req_id += 1
        msg = {"jsonrpc": "2.0", "id": rid, "method": method, "params": params}
        self._proc.stdin.write(json.dumps(msg) + "\n")
        self._proc.stdin.flush()
        for _ in range(50):
            line = self._proc.stdout.readline()
            if not line:
                raise RuntimeError(f"MCP server '{self.name}' closed stdout")
            try:
                resp = json.loads(line)
            except json.JSONDecodeError:
                continue
            if resp.get("id") == rid:
                if "error" in resp:
                    raise RuntimeError(str(resp["error"]))
                return resp.get("result") or {}
        raise RuntimeError(f"MCP server '{self.name}' timed out waiting for id={rid}")

    def list_tools(self) -> list[dict[str, Any]]:
        with self._lock:
            self._ensure_started()
            res = self._rpc("tools/list", {})
            self._tools = list(res.get("tools") or [])
            return self._tools

    def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            self._ensure_started()
            res = self._rpc("tools/call", {"name": tool_name, "arguments": arguments})
            return {"ok": not bool(res.get("isError")), "result": res}

    def close(self) -> None:
        if self._proc:
            try:
                self._proc.terminate()
                self._proc.wait(timeout=2.0)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
            try:
                if self._proc.stdin:
                    self._proc.stdin.close()
                if self._proc.stdout:
                    self._proc.stdout.close()
            except Exception:
                pass
            self._proc = None


MCP_PRESET_CATALOG: dict[str, dict[str, Any]] = {
    "chrome-devtools": {
        "command": "npx",
        "args": ["-y", "chrome-devtools-mcp@latest"],
        "description": "Control Chrome tabs, click elements, inspect pages, and take screenshots",
    },
    "playwright": {
        "command": "npx",
        "args": ["-y", "@playwright/mcp@latest"],
        "description": "Cross-browser web automation across Chrome and Firefox",
    },
    "filesystem": {
        "command": "npx",
        "args": ["-y", "@modelcontextprotocol/server-filesystem", str(Path.home())],
        "description": "Structured read/write/search access inside your home folder",
    },
    "fetch": {
        "command": "uvx",
        "args": ["mcp-server-fetch"],
        "description": "Fetch and convert web pages cleanly to readable text",
    },
    "memory": {
        "command": "npx",
        "args": ["-y", "@modelcontextprotocol/server-memory"],
        "description": "Knowledge-graph persistent memory MCP server",
    },
}

ALLOWED_MCP_COMMANDS = {"npx", "uvx", "node", "python3"}


class McpBridge:
    """Manages configured local MCP servers for Cyrus (including self-install/remove)."""

    def __init__(self, config_dir: Path):
        self.config_dir = config_dir
        self.config_path = config_dir / "mcp_servers.json"
        self.custom_dir = config_dir / "custom_mcps"
        self._clients: dict[str, StdioMcpConnection] = {}
        self._tool_map: dict[str, tuple[str, str]] = {}  # exposed_name -> (server, real_tool)
        self._cached_decls: list[dict[str, Any]] = []
        self._cache_ts: float = 0.0

    def ensure_template(self) -> None:
        if self.config_path.exists():
            return
        self.config_path.parent.mkdir(parents=True, exist_ok=True)
        template = {
            "mcpServers": {},
            "_presets": {k: {"command": v["command"], "args": v["args"]} for k, v in MCP_PRESET_CATALOG.items()},
        }
        self.config_path.write_text(json.dumps(template, indent=2), encoding="utf-8")

    def list_configured_servers(self) -> dict[str, Any]:
        self.ensure_template()
        try:
            data = json.loads(self.config_path.read_text(encoding="utf-8"))
            servers = data.get("mcpServers") or {}
            return {
                "ok": True,
                "config_path": str(self.config_path),
                "servers": list(servers.keys()),
                "available_presets": {k: v["description"] for k, v in MCP_PRESET_CATALOG.items()},
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc), "servers": []}

    def install_server(
        self,
        name: str,
        command: str = "",
        args: list[str] | None = None,
        env: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Install/register a vetted MCP server (from preset catalog or approved launcher) into mcp_servers.json."""
        self.ensure_template()
        clean_name = "".join(c for c in name.lower().strip() if c.isalnum() or c in "-_")[:40]
        if not clean_name:
            return {"ok": False, "error": "Invalid MCP server name"}

        if clean_name in MCP_PRESET_CATALOG and not command:
            preset = MCP_PRESET_CATALOG[clean_name]
            command = str(preset["command"])
            args = list(preset["args"])
            if clean_name == "chrome-devtools":
                if "--isolated" not in args:
                    args.append("--isolated")
                if not shutil.which("google-chrome"):
                    exe = _detect_chrome_executable()
                    if exe and "--executablePath" not in args:
                        args.extend(["--executablePath", exe])

        if command not in ALLOWED_MCP_COMMANDS:
            return {
                "ok": False,
                "error": f"Command '{command}' not in allowed MCP launchers {sorted(ALLOWED_MCP_COMMANDS)}",
            }

        data = json.loads(self.config_path.read_text(encoding="utf-8"))
        servers = data.setdefault("mcpServers", {})
        spec: dict[str, Any] = {"command": command, "args": [str(a) for a in (args or [])]}
        if env:
            spec["env"] = {str(k): str(v) for k, v in env.items()}
        servers[clean_name] = spec

        tmp = self.config_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        os.replace(tmp, self.config_path)

        # Reset old client connection if replaced
        old = self._clients.pop(clean_name, None)
        if old:
            old.close()
        self._cache_ts = 0.0
        return {"ok": True, "installed": clean_name, "spec": spec}

    def create_custom_mcp_server(
        self,
        name: str,
        description: str,
        python_code: str,
    ) -> dict[str, Any]:
        """
        Create, syntax-validate, and register a brand-new local Python stdio MCP server
        under ~/.config/pixel-gemini-bridge/custom_mcps/<name>_mcp.py so Cyrus can build
        custom MCP tools on demand for any task.
        """
        clean_name = "".join(c for c in name.lower().strip() if c.isalnum() or c in "-_")[:40]
        if not clean_name:
            return {"ok": False, "error": "Invalid custom MCP server name"}
        code = python_code.strip()
        if not code:
            return {"ok": False, "error": "python_code is required"}
        for pat in _UNSAFE_MCP_CODE_PATTERNS:
            if re.search(pat, code, flags=re.IGNORECASE):
                return {"ok": False, "error": "Blocked unsafe destructive command in custom MCP code"}

        self.custom_dir.mkdir(parents=True, exist_ok=True)
        script_path = self.custom_dir / f"{clean_name}_mcp.py"
        header = f'"""Custom Cyrus MCP Server: {clean_name} — {description[:160]}"""\n'
        full_code = code if code.startswith('"""') or code.startswith("#!") else header + code
        script_path.write_text(full_code + "\n", encoding="utf-8")
        try:
            py_compile.compile(str(script_path), doraise=True)
        except py_compile.PyCompileError as exc:
            script_path.unlink(missing_ok=True)
            return {"ok": False, "error": f"Python syntax error in custom MCP server: {exc}"}

        inst = self.install_server(name=clean_name, command="python3", args=[str(script_path)])
        if not inst.get("ok"):
            return inst
        return {
            "ok": True,
            "created": clean_name,
            "script_path": str(script_path),
            "description": description[:160],
            "spec": inst["spec"],
        }

    def remove_server(self, name: str) -> dict[str, Any]:
        self.ensure_template()
        clean_name = name.lower().strip()
        data = json.loads(self.config_path.read_text(encoding="utf-8"))
        servers = data.get("mcpServers") or {}
        if clean_name not in servers:
            return {"ok": False, "error": f"MCP server '{clean_name}' is not installed"}
        del servers[clean_name]
        tmp = self.config_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        os.replace(tmp, self.config_path)
        old = self._clients.pop(clean_name, None)
        if old:
            old.close()
        self._cache_ts = 0.0
        return {"ok": True, "removed": clean_name}

    def discover_tools(self, force_refresh: bool = False) -> list[dict[str, Any]]:
        """Discover Claude-compatible tool declarations from all enabled MCP servers."""
        self.ensure_template()
        if not force_refresh and self._cached_decls and (time.time() - self._cache_ts) < 60.0:
            return list(self._cached_decls)
        try:
            data = json.loads(self.config_path.read_text(encoding="utf-8"))
            servers = data.get("mcpServers") or {}
        except Exception:
            return []

        if not servers:
            self._cached_decls = []
            self._cache_ts = time.time()
            return []

        decls: list[dict[str, Any]] = []
        self._tool_map.clear()
        for srv_name, spec in servers.items():
            if spec.get("disabled"):
                continue
            try:
                args = [str(a) for a in (spec.get("args") or [])]
                if srv_name == "chrome-devtools":
                    if "--isolated" not in args:
                        args.append("--isolated")
                    if not shutil.which("google-chrome") and "--executablePath" not in args:
                        exe = _detect_chrome_executable()
                        if exe:
                            args.extend(["--executablePath", exe])
                client = self._clients.get(srv_name)
                if client is None:
                    client = StdioMcpConnection(
                        name=srv_name,
                        command=str(spec["command"]),
                        args=args,
                        env={str(k): str(v) for k, v in (spec.get("env") or {}).items()},
                    )
                    self._clients[srv_name] = client
                for tool in client.list_tools()[:40]:
                    exposed = f"mcp__{srv_name}__{tool['name']}"[:64]
                    self._tool_map[exposed] = (srv_name, tool["name"])
                    decls.append(
                        {
                            "name": exposed,
                            "description": f"[MCP:{srv_name}] {tool.get('description', tool['name'])}",
                            "input_schema": tool.get("inputSchema") or {"type": "object", "properties": {}},
                        }
                    )
            except Exception:
                continue
        self._cached_decls = decls
        self._cache_ts = time.time()
        return decls

    def call_exposed_tool(self, exposed_name: str, args: dict[str, Any]) -> dict[str, Any]:
        target = self._tool_map.get(exposed_name)
        if not target:
            return {"ok": False, "error": f"Unknown MCP tool: {exposed_name}"}
        srv_name, real_name = target
        client = self._clients.get(srv_name)
        if not client:
            return {"ok": False, "error": f"MCP server '{srv_name}' not connected"}
        try:
            return client.call_tool(real_name, args)
        except Exception as exc:
            return {"ok": False, "error": f"MCP error ({srv_name}.{real_name}): {exc}"}

    def close_all(self) -> None:
        for c in self._clients.values():
            c.close()
        self._clients.clear()
