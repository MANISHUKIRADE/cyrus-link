"""
Developer & DevOps Controller + Automatic Secret Redaction for Cyrus Link.

Provides safe, structured, secret-scrubbed DevOps operations:
- Secret redaction (`redact_secrets`) for API keys, tokens, JWTs, .env secrets, and PEM blocks
- Listening port inspection (`list_listening_ports`) & safe user-owned port termination (`kill_port`)
- Docker container listing, redacted log tailing, and restart (`docker_ps`, `docker_logs`, `docker_restart`)
- Git repo health & diff summary (`git_status_summary`) + GitHub CLI CI/PR status (`gh_ci_status`)
- Systemd service status & restart (`systemd_status`, `systemd_restart`)
- Safe `~/.ssh/config` host alias discovery (`list_ssh_hosts`, never reads private keys)
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
from pathlib import Path
from typing import Any

# --- Automatic Secret Redaction ---

_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # PEM private keys
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.MULTILINE,
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    # Anthropic / OpenAI / Stripe / generic sk- keys
    (re.compile(r"\bsk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_\-]{18,}\b"), "[REDACTED_API_KEY]"),
    # Google Cloud / Firebase API keys
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}\b"), "[REDACTED_GCP_KEY]"),
    # AWS Access Key ID
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    # GitHub personal/OAuth/fine-grained tokens
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"), "[REDACTED_GH_TOKEN]"),
    # Slack tokens
    (re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{16,}\b"), "[REDACTED_SLACK_TOKEN]"),
    # Bearer tokens & JWTs
    (re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._\-]{16,}"), r"\1[REDACTED_TOKEN]"),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"), "[REDACTED_JWT]"),
    # KEY=value secrets in env / logs / configs
    (
        re.compile(
            r"(?i)\b([A-Z0-9_]*(?:API_KEY|SECRET|PASSWORD|PASSWD|TOKEN|PRIVATE_KEY|ACCESS_KEY|AUTH_KEY)[A-Z0-9_]*)\s*([=:])\s*(['\"]?)([^\s'\",;]{6,})\3"
        ),
        r"\1\2\3[REDACTED]\3",
    ),
]


def redact_secrets(text: str) -> str:
    """Scrub API keys, tokens, JWTs, PEM blocks, and secret env values before logging or LLM calls."""
    if not text:
        return text
    out = text
    for pat, repl in _SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out


def classify_command_risk(command: str) -> tuple[str, str]:
    """
    Classify a shell/DevOps command into risk tiers:
    - 'green': read-only inspection (auto-run)
    - 'yellow': state-changing local action (restart, kill, stop)
    - 'red': destructive or remote-mutating action (requires explicit confirmation)
    """
    low = command.strip().lower()
    red_patterns = (
        "rm -rf", "rm -r", "docker system prune", "docker rm -f", "docker volume rm",
        "kubectl delete", "kubectl apply", "git push --force", "git push -f",
        "git reset --hard", "drop table", "drop database", "mkfs", "dd if=", "shutdown", "reboot",
    )
    if any(p in low for p in red_patterns):
        return "red", "destructive_or_irreversible"
    yellow_patterns = (
        "restart", "stop", "kill", "pkill", "systemctl start", "systemctl enable",
        "docker compose down", "docker compose up", "git commit", "git push", "npm install", "pip install",
    )
    if any(p in low for p in yellow_patterns):
        return "yellow", "state_changing"
    return "green", "read_only"


def check_tcp_port_open(port: int, host: str = "127.0.0.1", timeout: float = 0.8) -> bool:
    """Fast non-blocking TCP probe to check if a local dev server/service port is listening."""
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


class DevOpsController:
    """Safe, structured Developer & DevOps tools for the Linux laptop."""

    def __init__(self, workspace_root: Path | None = None):
        self.workspace_root = (workspace_root or Path.home()).resolve()

    @staticmethod
    def _run(args: list[str], cwd: Path | None = None, timeout: float = 12.0) -> tuple[int, str, str]:
        try:
            proc = subprocess.run(
                args,
                cwd=str(cwd) if cwd else None,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            return proc.returncode, redact_secrets(proc.stdout), redact_secrets(proc.stderr)
        except FileNotFoundError:
            return 127, "", f"Command not found: {args[0]}"
        except subprocess.TimeoutExpired:
            return 124, "", f"Command timed out after {timeout:.0f}s"
        except Exception as exc:
            return 1, "", str(exc)

    # --- Ports ---
    def list_listening_ports(self, limit: int = 30) -> dict[str, Any]:
        """List active TCP/UDP listening ports with PID and process name."""
        ports: list[dict[str, Any]] = []
        if shutil.which("ss"):
            rc, out, _ = self._run(["ss", "-tulpnH"], timeout=4.0)
            if rc == 0:
                seen: set[tuple[str, int, int]] = set()
                for line in out.splitlines():
                    parts = line.split()
                    if len(parts) < 5:
                        continue
                    proto = parts[0]
                    local = parts[4]
                    port_str = local.rsplit(":", 1)[-1]
                    if not port_str.isdigit():
                        continue
                    port = int(port_str)
                    addr = local.rsplit(":", 1)[0]
                    proc_info = " ".join(parts[6:]) if len(parts) > 6 else ""
                    name_m = re.search(r'"([^"]+)"', proc_info)
                    pid_m = re.search(r"pid=(\d+)", proc_info)
                    pid = int(pid_m.group(1)) if pid_m else 0
                    name = name_m.group(1) if name_m else ""
                    key = (proto, port, pid)
                    if key in seen:
                        continue
                    seen.add(key)
                    ports.append({"proto": proto, "address": addr, "port": port, "pid": pid, "process": name})
                ports.sort(key=lambda x: x["port"])
                return {"ok": True, "ports": ports[: max(1, min(100, limit))]}

        # Fallback via psutil if ss unavailable
        try:
            import psutil

            seen_p: set[tuple[int, int]] = set()
            for conn in psutil.net_connections(kind="inet"):
                if conn.status != "LISTEN" or not conn.laddr:
                    continue
                pid = int(conn.pid or 0)
                port = int(conn.laddr.port)
                if (port, pid) in seen_p:
                    continue
                seen_p.add((port, pid))
                pname = ""
                if pid:
                    try:
                        pname = psutil.Process(pid).name()
                    except Exception:
                        pass
                ports.append({"proto": "tcp", "address": conn.laddr.ip, "port": port, "pid": pid, "process": pname})
            ports.sort(key=lambda x: x["port"])
            return {"ok": True, "ports": ports[: max(1, min(100, limit))]}
        except Exception as exc:
            return {"ok": False, "error": str(exc), "ports": []}

    def kill_port(self, port: int) -> dict[str, Any]:
        """Safely terminate the user-owned process listening on a given TCP port (protects Cyrus ports)."""
        p = int(port)
        if p < 1024 or p in (8764, 8765):
            return {"ok": False, "error": f"Refusing to kill protected or system port {p}."}
        listed = self.list_listening_ports(limit=100)
        matches = [x for x in (listed.get("ports") or []) if x.get("port") == p and x.get("pid")]
        if not matches:
            return {"ok": False, "error": f"No user process with visible PID is listening on port {p}."}
        killed: list[dict[str, Any]] = []
        my_pid = os.getpid()
        for m in matches:
            pid = int(m["pid"])
            if pid == my_pid:
                continue
            try:
                os.kill(pid, 15)  # SIGTERM
                killed.append({"pid": pid, "process": m.get("process", ""), "port": p})
            except PermissionError:
                return {"ok": False, "error": f"Permission denied terminating PID {pid} ({m.get('process', '')})."}
            except ProcessLookupError:
                pass
        return {"ok": bool(killed), "killed": killed, "port": p}

    # --- Docker ---
    def docker_ps(self, all_containers: bool = True) -> dict[str, Any]:
        if not shutil.which("docker"):
            return {"ok": False, "available": False, "error": "Docker CLI not installed", "containers": []}
        args = ["docker", "ps", "--format", "{{json .}}"]
        if all_containers:
            args.insert(2, "-a")
        rc, out, err = self._run(args, timeout=6.0)
        if rc != 0:
            return {"ok": False, "available": True, "error": err.strip() or "Docker daemon unreachable", "containers": []}
        containers: list[dict[str, Any]] = []
        for line in out.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
                containers.append(
                    {
                        "id": str(row.get("ID", ""))[:12],
                        "name": row.get("Names", ""),
                        "image": row.get("Image", ""),
                        "status": row.get("Status", ""),
                        "state": row.get("State", ""),
                        "ports": row.get("Ports", ""),
                    }
                )
            except Exception:
                pass
        return {"ok": True, "available": True, "containers": containers}

    def docker_logs(self, container: str, tail: int = 80) -> dict[str, Any]:
        name = re.sub(r"[^A-Za-z0-9_.\-]", "", container.strip())
        if not name:
            return {"ok": False, "error": "Container name or ID is required."}
        n = max(5, min(300, int(tail)))
        rc, out, err = self._run(["docker", "logs", "--tail", str(n), name], timeout=8.0)
        combined = (out + ("\n" + err if err else "")).strip()
        if rc != 0:
            return {"ok": False, "container": name, "error": combined[:1000] or f"docker logs exited {rc}"}
        return {"ok": True, "container": name, "tail": n, "logs": combined[-6000:]}

    def docker_restart(self, container: str) -> dict[str, Any]:
        name = re.sub(r"[^A-Za-z0-9_.\-]", "", container.strip())
        if not name:
            return {"ok": False, "error": "Container name or ID is required."}
        rc, out, err = self._run(["docker", "restart", name], timeout=20.0)
        if rc != 0:
            return {"ok": False, "container": name, "error": (err or out).strip()[:400]}
        return {"ok": True, "container": name, "restarted": True}

    # --- Git & GitHub CI ---
    def _resolve_repo(self, repo_path: str = "") -> Path:
        if repo_path:
            p = Path(os.path.expanduser(repo_path)).resolve()
            if p.is_dir():
                return p
        return self.workspace_root

    def git_status_summary(self, repo_path: str = "") -> dict[str, Any]:
        cwd = self._resolve_repo(repo_path)
        rc, branch, err = self._run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=cwd, timeout=4.0)
        if rc != 0:
            return {"ok": False, "path": str(cwd), "error": err.strip() or "Not a git repository"}
        _, status_porcelain, _ = self._run(["git", "status", "--porcelain=v1", "-b"], cwd=cwd, timeout=4.0)
        _, diff_stat, _ = self._run(["git", "diff", "--stat"], cwd=cwd, timeout=4.0)
        _, recent_log, _ = self._run(["git", "log", "-n", "5", "--oneline"], cwd=cwd, timeout=4.0)
        lines = [l for l in status_porcelain.splitlines() if l.strip()]
        header = lines[0] if lines else ""
        changed = lines[1:40]
        return {
            "ok": True,
            "path": str(cwd),
            "branch": branch.strip(),
            "tracking": header,
            "changed_count": max(0, len(lines) - 1),
            "changed_files": changed,
            "diff_stat": diff_stat.strip()[:2000],
            "recent_commits": [l.strip() for l in recent_log.splitlines() if l.strip()],
        }

    def gh_ci_status(self, repo_path: str = "", limit: int = 5) -> dict[str, Any]:
        if not shutil.which("gh"):
            return {"ok": False, "available": False, "error": "GitHub CLI (gh) is not installed."}
        cwd = self._resolve_repo(repo_path)
        n = max(1, min(15, int(limit)))
        rc, out, err = self._run(
            ["gh", "run", "list", "--limit", str(n), "--json", "databaseId,displayTitle,status,conclusion,headBranch,workflowName,updatedAt"],
            cwd=cwd,
            timeout=10.0,
        )
        if rc != 0:
            return {"ok": False, "available": True, "error": (err or out).strip()[:400]}
        try:
            runs = json.loads(out)
        except Exception:
            runs = []
        return {"ok": True, "available": True, "path": str(cwd), "runs": runs}

    # --- Systemd Services ---
    def systemd_status(self, service: str = "", user: bool = True) -> dict[str, Any]:
        if not shutil.which("systemctl"):
            return {"ok": False, "error": "systemctl not available"}
        base = ["systemctl", "--user"] if user else ["systemctl"]
        if not service.strip():
            # List running/failed user services
            rc, out, err = self._run(
                base + ["list-units", "--type=service", "--no-pager", "--no-legend", "--plain"],
                timeout=5.0,
            )
            if rc != 0:
                return {"ok": False, "error": err.strip()[:300]}
            services = []
            for line in out.splitlines()[:40]:
                parts = line.split(None, 4)
                if len(parts) >= 4:
                    services.append(
                        {
                            "unit": parts[0],
                            "load": parts[1],
                            "active": parts[2],
                            "sub": parts[3],
                            "description": parts[4] if len(parts) > 4 else "",
                        }
                    )
            return {"ok": True, "scope": "user" if user else "system", "services": services}

        svc = re.sub(r"[^A-Za-z0-9_@.\-]", "", service.strip())
        rc, active_out, _ = self._run(base + ["is-active", svc], timeout=4.0)
        _, detail, _ = self._run(base + ["status", svc, "--no-pager", "-n", "12"], timeout=5.0)
        return {
            "ok": True,
            "service": svc,
            "scope": "user" if user else "system",
            "active_state": active_out.strip() or ("active" if rc == 0 else "inactive"),
            "detail": detail[:2500],
        }

    def systemd_restart(self, service: str, user: bool = True) -> dict[str, Any]:
        if not user:
            return {"ok": False, "error": "System-level systemctl restart requires sudo; only user services can be restarted directly."}
        svc = re.sub(r"[^A-Za-z0-9_@.\-]", "", service.strip())
        if not svc:
            return {"ok": False, "error": "Service name is required."}
        rc, out, err = self._run(["systemctl", "--user", "restart", svc], timeout=12.0)
        if rc != 0:
            return {"ok": False, "service": svc, "error": (err or out).strip()[:400]}
        _, state, _ = self._run(["systemctl", "--user", "is-active", svc], timeout=4.0)
        return {"ok": True, "service": svc, "active_state": state.strip() or "active"}

    # --- SSH Config Hosts (safe aliases only, NEVER keys) ---
    def list_ssh_hosts(self, config_path: Path | None = None) -> dict[str, Any]:
        cfg = config_path or (Path.home() / ".ssh" / "config")
        if not cfg.is_file():
            return {"ok": True, "hosts": []}
        hosts: list[dict[str, str]] = []
        current: dict[str, str] | None = None
        try:
            for raw in cfg.read_text(encoding="utf-8", errors="replace").splitlines():
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split(None, 1)
                if len(parts) < 2:
                    continue
                k, v = parts[0].lower(), parts[1].strip()
                if k == "host":
                    if "*" in v or "?" in v:
                        current = None
                        continue
                    for alias in v.split():
                        current = {"host": alias, "hostname": "", "user": "", "port": "22"}
                        hosts.append(current)
                elif current is not None and k in ("hostname", "user", "port"):
                    current[k] = v
        except Exception as exc:
            return {"ok": False, "error": str(exc), "hosts": []}
        return {"ok": True, "hosts": hosts}

    def snapshot(self) -> dict[str, Any]:
        """Combined DevOps dashboard payload for the Web UI."""
        ports = self.list_listening_ports(limit=25)
        docker = self.docker_ps(all_containers=True)
        ssh = self.list_ssh_hosts()
        svcs = self.systemd_status("", user=True)
        return {
            "ok": True,
            "ports": ports.get("ports", []),
            "docker_available": docker.get("available", False),
            "docker_error": docker.get("error") if not docker.get("ok") else None,
            "containers": docker.get("containers", []),
            "ssh_hosts": ssh.get("hosts", []),
            "user_services": (svcs.get("services") or [])[:20],
        }
