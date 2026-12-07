"""
Proactive Guardian & Extensible Rules Engine for Cyrus (Pixel Gemini Bridge).

Runs in the background inside the laptop daemon:
- Built-in monitors: Disk Full Guardian, CPU/RAM/Overheating Watchdog, Battery Advisor,
  Downloads Clutter Inspector, and Bridge Security Alerts
- User-extensible custom rules (persisted in proactive_rules.json):
  * metric_threshold (disk, ram, cpu, battery, temp >= or <= threshold)
  * process_exit (alert when a named process finishes)
  * reminder (timed reminder)
  * dir_watch (alert when new files matching a pattern appear in a folder)
- Delivers alerts to BOTH the Linux COSMIC desktop AND all connected Pixel 11 devices over E2EE.
"""

from __future__ import annotations

import asyncio
import fnmatch
import json
import os
import secrets
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable

from .controllers import SystemController
from .hud_overlay import publish_hud_state

try:
    import psutil  # type: ignore
except ImportError:  # pragma: no cover
    psutil = None


@dataclass
class ProactiveAlert:
    id: str
    ts: int
    severity: str  # "info" | "warn" | "critical"
    category: str
    title: str
    message: str
    suggested_prompt: str = ""
    rule_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ProactiveRule:
    id: str
    name: str
    kind: str  # "metric_threshold" | "process_exit" | "reminder" | "dir_watch"
    params: dict[str, Any] = field(default_factory=dict)
    enabled: bool = True
    one_shot: bool = False
    cooldown_seconds: int = 1800
    last_triggered: int = 0
    created_at: int = field(default_factory=lambda: int(time.time()))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "ProactiveRule":
        return cls(
            id=str(d["id"]),
            name=str(d.get("name", "Custom rule")),
            kind=str(d["kind"]),
            params=dict(d.get("params") or {}),
            enabled=bool(d.get("enabled", True)),
            one_shot=bool(d.get("one_shot", False)),
            cooldown_seconds=int(d.get("cooldown_seconds", 1800)),
            last_triggered=int(d.get("last_triggered", 0)),
            created_at=int(d.get("created_at", int(time.time()))),
        )


class ProactiveGuardian:
    """Monitors laptop health & custom user rules and emits actionable alerts."""

    def __init__(
        self,
        config_dir: Path,
        system_ctrl: SystemController,
        on_alert: Callable[[ProactiveAlert], Awaitable[None]] | None = None,
        check_interval: float = 60.0,
        notify_desktop: bool = True,
    ):
        self.config_dir = config_dir
        self.rules_path = config_dir / "proactive_rules.json"
        self.system_ctrl = system_ctrl
        self.on_alert = on_alert
        self.check_interval = check_interval
        self.notify_desktop = notify_desktop

        self.rules: dict[str, ProactiveRule] = {}
        self.alerts: list[ProactiveAlert] = []
        self._builtin_last: dict[str, float] = {}
        self._dir_snapshots: dict[str, set[str]] = {}
        self._proc_seen: dict[str, bool] = {}
        self._log_offsets: dict[str, int] = {}
        self._port_was_up: dict[str, bool] = {}
        self._task: asyncio.Task[None] | None = None
        self._running = False
        self.brain_store: Any = None
        self.agent: Any = None
        self.config_store: Any = None
        self._hot_proc_hits: dict[str, int] = {}
        self._awareness_cache: tuple[float, str] = (0.0, "")
        self._load_rules()

    def _load_rules(self) -> None:
        if not self.rules_path.exists():
            return
        try:
            data = json.loads(self.rules_path.read_text(encoding="utf-8"))
            for item in data.get("rules", []):
                r = ProactiveRule.from_dict(item)
                self.rules[r.id] = r
        except Exception:
            pass

    def _save_rules(self) -> None:
        self.config_dir.mkdir(parents=True, exist_ok=True)
        payload = {"rules": [r.to_dict() for r in self.rules.values()]}
        tmp = self.rules_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(tmp, self.rules_path)

    def add_rule(
        self,
        name: str,
        kind: str,
        params: dict[str, Any],
        one_shot: bool = False,
        cooldown_seconds: int = 1800,
    ) -> ProactiveRule:
        valid_kinds = {"metric_threshold", "process_exit", "reminder", "dir_watch", "port_down", "log_error"}
        if kind not in valid_kinds:
            raise ValueError(f"Unsupported rule kind '{kind}'. Must be one of {sorted(valid_kinds)}")
        rule = ProactiveRule(
            id=secrets.token_hex(6),
            name=name[:80],
            kind=kind,
            params=dict(params),
            one_shot=one_shot or kind in ("reminder", "process_exit"),
            cooldown_seconds=max(10, int(cooldown_seconds)),
        )
        # Initialize baseline for dir_watch / log_error so we only alert on NEW files or NEW error lines
        if kind == "dir_watch":
            target = Path(os.path.expanduser(str(params.get("path", "~/Downloads"))))
            if target.is_dir():
                self._dir_snapshots[rule.id] = {p.name for p in target.iterdir()}
        elif kind == "log_error":
            log_file = Path(os.path.expanduser(str(params.get("path", ""))))
            if log_file.is_file():
                try:
                    self._log_offsets[rule.id] = log_file.stat().st_size
                except Exception:
                    self._log_offsets[rule.id] = 0
        self.rules[rule.id] = rule
        self._save_rules()
        return rule

    def list_rules(self) -> list[dict[str, Any]]:
        return [r.to_dict() for r in self.rules.values()]

    def remove_rule(self, rule_id: str) -> bool:
        if rule_id in self.rules:
            del self.rules[rule_id]
            self._dir_snapshots.pop(rule_id, None)
            self._proc_seen.pop(rule_id, None)
            self._save_rules()
            return True
        return False

    def list_alerts(self, limit: int = 25) -> list[dict[str, Any]]:
        return [a.to_dict() for a in self.alerts[-limit:]]

    def dismiss_alert(self, alert_id: str) -> bool:
        before = len(self.alerts)
        self.alerts = [a for a in self.alerts if a.id != alert_id]
        return len(self.alerts) < before

    def _cooldown_ok(self, key: str, seconds: float) -> bool:
        now = time.time()
        last = self._builtin_last.get(key, 0.0)
        if now - last >= seconds:
            self._builtin_last[key] = now
            return True
        return False

    async def emit_alert(
        self,
        severity: str,
        category: str,
        title: str,
        message: str,
        suggested_prompt: str = "",
        rule_id: str | None = None,
        speak: bool = True,
    ) -> ProactiveAlert:
        alert = ProactiveAlert(
            id=secrets.token_hex(6),
            ts=int(time.time()),
            severity=severity,
            category=category,
            title=title,
            message=message,
            suggested_prompt=suggested_prompt,
            rule_id=rule_id,
        )
        self.alerts.append(alert)
        if len(self.alerts) > 50:
            self.alerts = self.alerts[-50:]

        if self.notify_desktop:
            await asyncio.to_thread(self.system_ctrl.notify, f"Cyrus: {title}", message)
            publish_hud_state(
                "alert",
                assistant_name="Cyrus",
                subtitle=title,
                reply_text=message,
                tools=[category],
                audio_level=0.6,
                ttl_seconds=12.0,
            )
            if speak:
                await self._speak_alert(f"{title}. {message}")

        if self.on_alert is not None:
            try:
                await self.on_alert(alert)
            except Exception:
                pass
        return alert

    async def _speak_alert(self, spoken_text: str) -> None:
        try:
            from .tls import load_env_file
            from .voice_sirius import speak_text

            load_env_file(self.config_dir / "env")
            cfg = self.config_store.load() if self.config_store is not None else {}
            if cfg.get("speak_replies") is False:
                return
            engine = await asyncio.to_thread(
                speak_text,
                spoken_text[:450],
                tts_engine=str(cfg.get("tts_engine", "auto")),
                tts_voice=str(cfg.get("tts_voice", "en-IN-Chirp3-HD-Charon")),
                config_dir=self.config_dir,
                gcp_project_id=str(cfg.get("gcp_project_id", "")),
                monthly_budget_usd=float(cfg.get("monthly_budget_usd", 8.50)),
            )
            print(f"[Proactive voice alert ({engine})] {spoken_text[:90]}", flush=True)
        except Exception as exc:
            print(f"[Proactive voice alert error] {exc}", flush=True)

    async def run_due_tasks(self) -> list[ProactiveAlert]:
        """Execute any due scheduled tasks/reminders and notify with BOTH voice and text."""
        if self.brain_store is None:
            return []
        due = self.brain_store.get_due_tasks()
        emitted: list[ProactiveAlert] = []
        for task in due:
            title = str(task.get("title") or "Scheduled Task")
            prompt = str(task.get("action_prompt") or "").strip()
            msg = title
            if prompt and self.agent is not None:
                try:
                    res = await asyncio.to_thread(
                        self.agent.ask,
                        prompt=prompt,
                        session_key="scheduled-task",
                    )
                    msg = str(res.get("reply") or title)
                except Exception as exc:
                    msg = f"{title} (error: {exc})"
            self.brain_store.mark_task_executed(task["id"], msg)
            emitted.append(
                await self.emit_alert(
                    severity="info",
                    category="scheduled_task",
                    title=title,
                    message=msg,
                    speak=bool(task.get("speak_notify", True)),
                )
            )
        return emitted

    def collect_metrics(self) -> dict[str, Any]:
        st = self.system_ctrl.get_status()
        temp_c = self.system_ctrl.get_max_temperature()
        st["temp_c"] = temp_c
        return st

    def live_awareness_line(self) -> str:
        """Fast 20s-cached summary of current laptop state & active alerts for prompt awareness."""
        now = time.time()
        if self._awareness_cache[1] and (now - self._awareness_cache[0]) < 20.0:
            return self._awareness_cache[1]
        try:
            st = self.collect_metrics()
            parts: list[str] = []
            if st.get("cpu_percent") is not None:
                parts.append(f"CPU {st['cpu_percent']:.0f}%")
            if st.get("memory_percent") is not None:
                parts.append(f"RAM {st['memory_percent']:.0f}%")
            if st.get("disk_percent") is not None:
                parts.append(f"Disk {st['disk_percent']:.0f}%")
            if st.get("temp_c") is not None:
                parts.append(f"Temp {st['temp_c']:.0f}C")
            batt = st.get("battery")
            if isinstance(batt, dict) and batt.get("percent") is not None:
                parts.append(f"Battery {batt['percent']:.0f}% ({'charging' if batt.get('plugged') else 'unplugged'})")
            active_alerts = [a.title for a in self.alerts[-3:]]
            line = "Live laptop state: " + ", ".join(parts)
            if active_alerts:
                line += " | Active alerts: " + "; ".join(active_alerts)
            self._awareness_cache = (now, line)
            return line
        except Exception:
            return ""

    def daily_brief(self) -> dict[str, Any]:
        st = self.collect_metrics()
        top_procs = self.system_ctrl.get_top_processes(limit=5)
        disk_info = self.system_ctrl.analyze_disk_usage(max_entries=6)
        return {
            "ok": True,
            "hostname": st.get("hostname"),
            "cpu_percent": st.get("cpu_percent"),
            "memory_percent": st.get("memory_percent"),
            "disk_percent": st.get("disk_percent"),
            "temp_c": st.get("temp_c"),
            "battery": st.get("battery"),
            "top_processes": top_procs.get("processes", []),
            "disk_summary": disk_info,
            "active_custom_rules": len([r for r in self.rules.values() if r.enabled]),
            "recent_alerts": self.list_alerts(limit=10),
        }

    async def check_once(self, metrics_override: dict[str, Any] | None = None) -> list[ProactiveAlert]:
        """Run one pass of built-in monitors + user custom rules."""
        emitted: list[ProactiveAlert] = []
        st = metrics_override if metrics_override is not None else await asyncio.to_thread(self.collect_metrics)

        # 1. Disk Space Guardian
        disk_pct = st.get("disk_percent")
        if isinstance(disk_pct, (int, float)):
            if disk_pct >= 95 and self._cooldown_ok("disk_critical", 1800):
                emitted.append(
                    await self.emit_alert(
                        severity="critical",
                        category="disk",
                        title=f"Disk critically full ({disk_pct:.1f}%)",
                        message="Quick heads up, your drive is almost full. Want me to check the biggest folders or clear safe caches?",
                        suggested_prompt="Analyze what is filling my disk and suggest safe caches I can clean",
                        speak=True,
                    )
                )
            elif 85 <= disk_pct < 95 and self._cooldown_ok("disk_warn", 3600):
                emitted.append(
                    await self.emit_alert(
                        severity="warn",
                        category="disk",
                        title=f"Disk space running low ({disk_pct:.1f}%)",
                        message="Over 85% of your disk is used. Want Cyrus to check large files and caches?",
                        suggested_prompt="Analyze what is taking up space on my disk",
                    )
                )

        # 2. RAM & CPU Watchdog
        ram_pct = st.get("memory_percent")
        if isinstance(ram_pct, (int, float)) and ram_pct >= 88 and self._cooldown_ok("ram_high", 900):
            top = self.system_ctrl.get_top_processes(limit=3, sort_by="memory").get("processes", [])
            names = ", ".join(f"{p['name']} ({p['memory_mb']} MB)" for p in top) or "high usage"
            emitted.append(
                await self.emit_alert(
                    severity="warn",
                    category="memory",
                    title=f"High RAM usage ({ram_pct:.1f}%)",
                    message=f"Heads up, memory is up to {ram_pct:.0f} percent. Top apps are {names}.",
                    suggested_prompt="Show my top memory-hungry processes and advise what is safe to close",
                    speak=ram_pct >= 90,
                )
            )

        # Sustained runaway process watchdog (>85% CPU for 2 consecutive checks)
        top_cpu = self.system_ctrl.get_top_processes(limit=2, sort_by="cpu").get("processes", [])
        hot_now = {p["name"] for p in top_cpu if float(p.get("cpu_percent") or 0) >= 85.0}
        for pname in list(self._hot_proc_hits):
            if pname not in hot_now:
                self._hot_proc_hits.pop(pname, None)
        for pname in hot_now:
            self._hot_proc_hits[pname] = self._hot_proc_hits.get(pname, 0) + 1
            if self._hot_proc_hits[pname] >= 2 and self._cooldown_ok(f"runaway_{pname}", 1200):
                emitted.append(
                    await self.emit_alert(
                        severity="warn",
                        category="cpu",
                        title=f"Runaway process: {pname}",
                        message=f"Quick heads up, {pname} has been maxing out your CPU for a bit. Want me to check it?",
                        suggested_prompt=f"Check what {pname} is doing and whether it is safe to restart or close",
                        speak=True,
                    )
                )

        cpu_pct = st.get("cpu_percent")
        if isinstance(cpu_pct, (int, float)) and cpu_pct >= 92 and self._cooldown_ok("cpu_high", 600):
            top = self.system_ctrl.get_top_processes(limit=3, sort_by="cpu").get("processes", [])
            names = ", ".join(f"{p['name']} ({p['cpu_percent']}%)" for p in top) or "high load"
            emitted.append(
                await self.emit_alert(
                    severity="warn",
                    category="cpu",
                    title=f"High CPU load ({cpu_pct:.1f}%)",
                    message=f"Heaviest processes: {names}.",
                    suggested_prompt="Check what processes are spiking my CPU right now",
                )
            )

        # 3. Overheating / Thermal Watchdog
        temp_c = st.get("temp_c")
        if isinstance(temp_c, (int, float)) and temp_c >= 85 and self._cooldown_ok("thermal_high", 600):
            emitted.append(
                await self.emit_alert(
                    severity="critical",
                    category="thermal",
                    title=f"Laptop running hot ({temp_c:.0f}°C)",
                    message=f"Heads up, your laptop is running hot at {temp_c:.0f} degrees. Want me to check what's heating it up?",
                    suggested_prompt="Check top CPU processes causing my laptop to overheat",
                    speak=True,
                )
            )

        # 4. Battery & Power Advisor
        batt = st.get("battery")
        if isinstance(batt, dict) and batt.get("percent") is not None:
            bpct = float(batt["percent"])
            plugged = bool(batt.get("plugged"))
            if not plugged and bpct <= 20 and self._cooldown_ok("battery_low", 900):
                emitted.append(
                    await self.emit_alert(
                        severity="warn",
                        category="battery",
                        title=f"Low battery ({bpct:.0f}%)",
                        message=f"Quick heads up, your battery is down to {bpct:.0f} percent and unplugged. Want me to dim the screen?",
                        suggested_prompt="Set laptop brightness to 30% to save battery",
                        speak=True,
                    )
                )
            elif plugged and bpct >= 98 and self._cooldown_ok("battery_full", 3600):
                emitted.append(
                    await self.emit_alert(
                        severity="info",
                        category="battery",
                        title=f"Battery fully charged ({bpct:.0f}%)",
                        message="You can unplug your charger to preserve long-term battery health.",
                        suggested_prompt="Check my laptop power status",
                        speak=False,
                    )
                )

        # 5. User-Extensible Custom Rules
        now = int(time.time())
        changed = False
        for rule in list(self.rules.values()):
            if not rule.enabled:
                continue
            if rule.last_triggered and (now - rule.last_triggered) < rule.cooldown_seconds:
                continue

            triggered_msg = self._evaluate_custom_rule(rule, st, now)
            if triggered_msg:
                rule.last_triggered = now
                if rule.one_shot:
                    rule.enabled = False
                changed = True
                emitted.append(
                    await self.emit_alert(
                        severity=str(rule.params.get("severity", "info")),
                        category=f"custom:{rule.kind}",
                        title=rule.name,
                        message=triggered_msg,
                        suggested_prompt=str(rule.params.get("suggested_prompt", "")),
                        rule_id=rule.id,
                    )
                )
        if changed:
            self._save_rules()
        return emitted

    def _evaluate_custom_rule(
        self, rule: ProactiveRule, st: dict[str, Any], now: int
    ) -> str | None:
        if rule.kind == "reminder":
            due = int(rule.params.get("trigger_at", 0))
            if due > 0 and now >= due:
                return str(rule.params.get("message", rule.name))
            return None

        if rule.kind == "metric_threshold":
            metric = str(rule.params.get("metric", ""))
            op = str(rule.params.get("op", ">="))
            threshold = float(rule.params.get("threshold", 0))
            if metric == "battery_percent":
                val = (st.get("battery") or {}).get("percent")
            else:
                val = st.get(metric)
            if not isinstance(val, (int, float)):
                return None
            hit = (val >= threshold) if op == ">=" else (val <= threshold)
            if hit:
                custom = rule.params.get("message")
                return str(custom) if custom else f"{metric} reached {val:.1f} ({op} {threshold})"
            return None

        if rule.kind == "process_exit":
            target = str(rule.params.get("process_name", "")).lower().strip()
            if not target or psutil is None:
                return None
            running = False
            for p in psutil.process_iter(["name", "cmdline"]):
                try:
                    pname = (p.info.get("name") or "").lower()
                    cmdline = " ".join(p.info.get("cmdline") or []).lower()
                    if target in pname or target in cmdline:
                        running = True
                        break
                except Exception:
                    continue
            if running:
                self._proc_seen[rule.id] = True
                return None
            if self._proc_seen.get(rule.id):
                self._proc_seen.pop(rule.id, None)
                return f"Watched process '{target}' has finished running."
            return None

        if rule.kind == "dir_watch":
            folder = Path(os.path.expanduser(str(rule.params.get("path", "~/Downloads"))))
            pattern = str(rule.params.get("pattern", "*"))
            if not folder.is_dir():
                return None
            current = {p.name for p in folder.iterdir()}
            prev = self._dir_snapshots.get(rule.id)
            self._dir_snapshots[rule.id] = current
            if prev is None:
                return None
            added = sorted(name for name in (current - prev) if fnmatch.fnmatch(name, pattern))
            if added:
                return f"New files in {folder}: {', '.join(added[:5])}"
            return None

        if rule.kind == "port_down":
            from .devops import check_tcp_port_open

            port = int(rule.params.get("port", 0))
            host = str(rule.params.get("host", "127.0.0.1"))
            if port <= 0:
                return None
            is_up = check_tcp_port_open(port, host=host, timeout=0.6)
            prev_up = self._port_was_up.get(rule.id)
            self._port_was_up[rule.id] = is_up
            if not is_up and prev_up is not False:
                return f"Watched service on {host}:{port} is down and not accepting connections."
            return None

        if rule.kind == "log_error":
            import re as _re
            from .devops import redact_secrets

            log_path = Path(os.path.expanduser(str(rule.params.get("path", ""))))
            if not log_path.is_file():
                return None
            pattern = str(rule.params.get("pattern") or r"(ERROR|FATAL|Traceback|OOMKilled|CRITICAL|502 Bad Gateway)")
            try:
                size = log_path.stat().st_size
                offset = self._log_offsets.get(rule.id, 0)
                if size < offset:
                    offset = 0  # Log rotated/truncated
                if size == offset:
                    return None
                with log_path.open("rb") as fp:
                    fp.seek(offset)
                    chunk = fp.read(min(65536, size - offset)).decode("utf-8", errors="replace")
                self._log_offsets[rule.id] = size
                rx = _re.compile(pattern, flags=_re.IGNORECASE)
                for line in chunk.splitlines():
                    if rx.search(line):
                        clean_line = redact_secrets(line.strip())[:200]
                        return f"Error spotted in {log_path.name}: {clean_line}"
            except Exception:
                return None
            return None

        return None

    async def start(self) -> None:
        self._running = True
        self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        self._running = False
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    async def _loop(self) -> None:
        # Small initial delay so daemon finishes booting first
        await asyncio.sleep(3.0)
        while self._running:
            try:
                await self.run_due_tasks()
                await self.check_once()
            except asyncio.CancelledError:
                raise
            except Exception:
                pass
            await asyncio.sleep(min(self.check_interval, 10.0))
