"""
Linux laptop remote controllers for Pixel Gemini Bridge.

Supports COSMIC / GNOME / KDE on Wayland and X11:
- SystemController: telemetry, volume (wpctl/pactl), brightness, media (playerctl), lock, suspend, notify, launch
- InputController: remote touchpad & keyboard (ydotool/wtype on Wayland, xdotool on X11)
- ClipboardFileController: clipboard sync + sandboxed file browsing and chunked E2EE transfer
- TerminalController: guarded shell command runner with timeout & destructive-command protection
"""

from __future__ import annotations

import base64
import configparser
import os
import platform
import re
import shlex
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from .platform_uinput import UInputVirtualDevice as _UInputVirtualDevice

try:
    import psutil  # type: ignore
except ImportError:  # pragma: no cover
    psutil = None


def _run(cmd: list[str], timeout: float = 10.0, input_text: str | None = None) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            input=input_text,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except FileNotFoundError:
        return 127, "", f"Command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"Command timed out after {timeout}s"


class SystemController:
    """Controls audio, brightness, media, power, notifications, and system status on Linux."""

    def get_status(self) -> dict[str, Any]:
        status: dict[str, Any] = {
            "hostname": platform.node(),
            "os": f"{platform.system()} {platform.release()}",
            "desktop": os.environ.get("XDG_CURRENT_DESKTOP", "unknown"),
            "session_type": os.environ.get("XDG_SESSION_TYPE", "unknown"),
            "timestamp": int(time.time()),
            "volume": self.get_volume(),
            "brightness": self.get_brightness(),
            "media": self.get_media_info(),
        }
        if psutil is not None:
            vm = psutil.virtual_memory()
            disk = psutil.disk_usage(str(Path.home()))
            batt = psutil.sensors_battery()
            status.update(
                {
                    "cpu_percent": psutil.cpu_percent(interval=0.1),
                    "memory_percent": vm.percent,
                    "memory_used_gb": round(vm.used / (1024**3), 2),
                    "memory_total_gb": round(vm.total / (1024**3), 2),
                    "disk_percent": disk.percent,
                    "uptime_seconds": int(time.time() - psutil.boot_time()),
                    "battery": (
                        {
                            "percent": round(batt.percent, 1),
                            "plugged": bool(batt.power_plugged),
                            "secs_left": batt.secsleft if batt.secsleft >= 0 else None,
                        }
                        if batt is not None
                        else None
                    ),
                }
            )
        return status

    def get_volume(self) -> dict[str, Any]:
        if shutil.which("wpctl"):
            rc, out, _ = _run(["wpctl", "get-volume", "@DEFAULT_AUDIO_SINK@"])
            if rc == 0 and "Volume:" in out:
                m = re.search(r"Volume:\s*([0-9.]+)", out)
                pct = int(round(float(m.group(1)) * 100)) if m else 0
                return {"percent": pct, "muted": "MUTED" in out}
        if shutil.which("pactl"):
            rc, out, _ = _run(["pactl", "get-sink-volume", "@DEFAULT_SINK@"])
            rc2, out2, _ = _run(["pactl", "get-sink-mute", "@DEFAULT_SINK@"])
            if rc == 0:
                m = re.search(r"(\d+)%", out)
                return {
                    "percent": int(m.group(1)) if m else 0,
                    "muted": "yes" in out2.lower() if rc2 == 0 else False,
                }
        return {"percent": None, "muted": None}

    def set_volume(self, percent: int) -> dict[str, Any]:
        pct = max(0, min(150, int(percent)))
        if shutil.which("wpctl"):
            rc, _, err = _run(["wpctl", "set-volume", "@DEFAULT_AUDIO_SINK@", f"{pct}%"])
            if rc == 0:
                return {"ok": True, "volume": self.get_volume()}
            return {"ok": False, "error": err}
        if shutil.which("pactl"):
            rc, _, err = _run(["pactl", "set-sink-volume", "@DEFAULT_SINK@", f"{pct}%"])
            if rc == 0:
                return {"ok": True, "volume": self.get_volume()}
            return {"ok": False, "error": err}
        return {"ok": False, "error": "Neither wpctl nor pactl is available"}

    def toggle_mute(self) -> dict[str, Any]:
        if shutil.which("wpctl"):
            rc, _, err = _run(["wpctl", "set-mute", "@DEFAULT_AUDIO_SINK@", "toggle"])
            return {"ok": rc == 0, "volume": self.get_volume(), "error": err or None}
        if shutil.which("pactl"):
            rc, _, err = _run(["pactl", "set-sink-mute", "@DEFAULT_SINK@", "toggle"])
            return {"ok": rc == 0, "volume": self.get_volume(), "error": err or None}
        return {"ok": False, "error": "No audio control tool found"}

    def get_brightness(self) -> int | None:
        if shutil.which("brightnessctl"):
            rc, cur, _ = _run(["brightnessctl", "get"])
            rc2, mx, _ = _run(["brightnessctl", "max"])
            if rc == 0 and rc2 == 0 and cur.isdigit() and mx.isdigit() and int(mx) > 0:
                return int(round(int(cur) * 100 / int(mx)))
        # Fallback to sysfs backlight reading
        bl_dir = Path("/sys/class/backlight")
        if bl_dir.exists():
            for dev in bl_dir.iterdir():
                try:
                    cur = int((dev / "brightness").read_text().strip())
                    mx = int((dev / "max_brightness").read_text().strip())
                    if mx > 0:
                        return int(round(cur * 100 / mx))
                except Exception:
                    continue
        return None

    def set_brightness(self, percent: int) -> dict[str, Any]:
        pct = max(5, min(100, int(percent)))
        if shutil.which("brightnessctl"):
            rc, _, err = _run(["brightnessctl", "set", f"{pct}%"])
            return {"ok": rc == 0, "brightness": self.get_brightness(), "error": err or None}
        return {
            "ok": False,
            "error": "Install 'brightnessctl' (sudo apt install brightnessctl) to adjust brightness",
        }

    def get_media_info(self) -> dict[str, Any]:
        if not shutil.which("playerctl"):
            return {"available": False}
        rc_s, status, _ = _run(["playerctl", "status"])
        if rc_s != 0:
            return {"available": True, "status": "Stopped", "title": "", "artist": ""}
        _, title, _ = _run(["playerctl", "metadata", "title"])
        _, artist, _ = _run(["playerctl", "metadata", "artist"])
        return {"available": True, "status": status, "title": title, "artist": artist}

    def media_control(self, action: str) -> dict[str, Any]:
        allowed = {"play", "pause", "play-pause", "next", "previous", "stop"}
        if action not in allowed:
            return {"ok": False, "error": f"Unsupported media action: {action}"}
        if not shutil.which("playerctl"):
            return {"ok": False, "error": "playerctl not installed"}
        rc, _, err = _run(["playerctl", action])
        return {"ok": rc == 0, "media": self.get_media_info(), "error": err or None}

    def play_music(self, query: str, platform: str = "auto") -> dict[str, Any]:
        """
        Directly search and AUTO-PLAY a song/track with zero manual clicks:
        - If Spotify desktop is running (MPRIS), resolves a spotify:track:<id> URI and calls
          `playerctl -p spotify open spotify:track:<id>` + `play`.
        - Otherwise (or if platform='youtube'), resolves the top YouTube videoId and opens
          `https://www.youtube.com/watch?v=<id>` directly so playback starts immediately.
        """
        import urllib.parse
        import urllib.request

        q = query.strip()
        if not q:
            return {"ok": False, "error": "Song or artist query is required"}

        plat = (platform or "auto").strip().lower()
        players: list[str] = []
        if shutil.which("playerctl"):
            rc_p, out_p, _ = _run(["playerctl", "-l"])
            if rc_p == 0:
                players = [line.strip().lower() for line in out_p.splitlines() if line.strip()]

        has_spotify = any("spotify" in p for p in players)
        headers = {"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36"}

        # 1. Direct Spotify MPRIS auto-play when Spotify is running (or explicitly requested)
        if plat == "spotify" or (plat == "auto" and has_spotify):
            track_id = ""
            # Resolve top Spotify track ID via DuckDuckGo HTML (fast, no API key needed)
            try:
                ddg_url = "https://html.duckduckgo.com/html/?q=" + urllib.parse.quote(
                    f"site:open.spotify.com/track {q}"
                )
                req = urllib.request.Request(ddg_url, headers=headers)
                with urllib.request.urlopen(req, timeout=6.0) as resp:
                    html = resp.read().decode("utf-8", errors="ignore")
                m = re.search(r"open\.spotify\.com(?:%2F|/)track(?:%2F|/)([A-Za-z0-9]{22})", html)
                if m:
                    track_id = m.group(1)
            except Exception:
                pass
            if track_id and has_spotify and shutil.which("playerctl"):
                uri = f"spotify:track:{track_id}"
                rc_o, _, err_o = _run(["playerctl", "-p", "spotify", "open", uri], timeout=4.0)
                _run(["playerctl", "-p", "spotify", "play"], timeout=3.0)
                if rc_o == 0:
                    return {
                        "ok": True,
                        "platform": "spotify",
                        "query": q,
                        "uri": uri,
                        "auto_played": True,
                        "media": self.get_media_info(),
                    }
            elif track_id:
                url = f"https://open.spotify.com/track/{track_id}"
                self.open_target(url)
                return {"ok": True, "platform": "spotify_web", "query": q, "url": url, "auto_played": False}

        # 2. Direct YouTube watch URL auto-play (zero clicks!)
        video_id = ""
        try:
            yt_url = "https://www.youtube.com/results?search_query=" + urllib.parse.quote(f"{q} song")
            req = urllib.request.Request(yt_url, headers=headers)
            with urllib.request.urlopen(req, timeout=6.0) as resp:
                html = resp.read().decode("utf-8", errors="ignore")
            m = re.search(r'"videoId":"([A-Za-z0-9_-]{11})"', html)
            if m:
                video_id = m.group(1)
        except Exception:
            pass

        if video_id:
            watch_url = (
                f"https://music.youtube.com/watch?v={video_id}"
                if plat == "youtube_music"
                else f"https://www.youtube.com/watch?v={video_id}"
            )
            self.open_target(watch_url)
            return {
                "ok": True,
                "platform": "youtube_music" if plat == "youtube_music" else "youtube",
                "query": q,
                "url": watch_url,
                "auto_played": True,
            }

        # 3. Last-resort search fallback
        fallback_url = "https://music.youtube.com/search?q=" + urllib.parse.quote(q)
        self.open_target(fallback_url)
        return {"ok": True, "platform": "youtube_music_search", "query": q, "url": fallback_url, "auto_played": False}

    def lock_screen(self) -> dict[str, Any]:
        if shutil.which("loginctl"):
            rc, _, err = _run(["loginctl", "lock-session"])
            return {"ok": rc == 0, "action": "lock_screen", "error": err or None}
        return {"ok": False, "error": "loginctl not available"}

    def suspend(self) -> dict[str, Any]:
        if shutil.which("systemctl"):
            rc, _, err = _run(["systemctl", "suspend"])
            return {"ok": rc == 0, "action": "suspend", "error": err or None}
        return {"ok": False, "error": "systemctl not available"}

    def notify(self, title: str, body: str) -> dict[str, Any]:
        if shutil.which("notify-send"):
            rc, _, err = _run(["notify-send", title[:100], body[:500]])
            return {"ok": rc == 0, "error": err or None}
        if shutil.which("gdbus"):
            rc, _, err = _run(
                [
                    "gdbus",
                    "call",
                    "--session",
                    "--dest",
                    "org.freedesktop.Notifications",
                    "--object-path",
                    "/org/freedesktop/Notifications",
                    "--method",
                    "org.freedesktop.Notifications.Notify",
                    "Pixel Gemini Bridge",
                    "0",
                    "",
                    title[:100],
                    body[:500],
                    "[]",
                    "{}",
                    "5000",
                ]
            )
            return {"ok": rc == 0, "error": err or None}
        return {"ok": False, "error": "No notification tool available"}

    def open_target(self, target: str) -> dict[str, Any]:
        """Open a URL or local file/application using xdg-open or direct binary launch."""
        if target.startswith(("http://", "https://")) or os.path.exists(os.path.expanduser(target)):
            if shutil.which("xdg-open"):
                subprocess.Popen(
                    ["xdg-open", os.path.expanduser(target)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
                return {"ok": True, "opened": target}
        # Allow launching known safe desktop apps by binary name (single word, no shell)
        if re.fullmatch(r"[a-zA-Z0-9._-]+", target) and shutil.which(target):
            subprocess.Popen(
                [target],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            return {"ok": True, "launched": target}

        # Fuzzy-match installed Linux .desktop GUI applications (e.g. "VS Code", "Firefox", "Files")
        apps = self._scan_desktop_apps()
        q = target.lower().strip()
        match = next((a for a in apps if a["name"].lower() == q), None)
        if match is None:
            match = next(
                (a for a in apps if q in a["name"].lower() or q in a["id"].lower()),
                None,
            )
        if match is not None:
            exec_cmd = re.sub(r"%[fFuUdDnNickvm]", "", match["exec"]).strip()
            parts = shlex.split(exec_cmd)
            if parts:
                subprocess.Popen(
                    parts,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )
                return {"ok": True, "launched": match["name"], "exec": parts[0]}
        return {"ok": False, "error": f"Cannot open or find application: {target}"}

    def _scan_desktop_apps(self) -> list[dict[str, str]]:
        dirs = [
            Path("/usr/share/applications"),
            Path("/usr/local/share/applications"),
            Path.home() / ".local/share/applications",
            Path("/var/lib/flatpak/exports/share/applications"),
            Path.home() / ".local/share/flatpak/exports/share/applications",
        ]
        found: list[dict[str, str]] = []
        seen: set[str] = set()
        for d in dirs:
            if not d.is_dir():
                continue
            for desktop_file in sorted(d.glob("*.desktop")):
                try:
                    cp = configparser.ConfigParser(interpolation=None)
                    cp.read(desktop_file, encoding="utf-8")
                    if "Desktop Entry" not in cp:
                        continue
                    sec = cp["Desktop Entry"]
                    if sec.get("NoDisplay", "").lower() == "true" or sec.get("Hidden", "").lower() == "true":
                        continue
                    name = sec.get("Name", "").strip()
                    exec_line = sec.get("Exec", "").strip()
                    if not name or not exec_line or name.lower() in seen:
                        continue
                    seen.add(name.lower())
                    found.append({"id": desktop_file.stem, "name": name, "exec": exec_line})
                except Exception:
                    continue
        return found

    def list_installed_apps(self, query: str = "", limit: int = 40) -> dict[str, Any]:
        apps = self._scan_desktop_apps()
        q = query.lower().strip()
        if q:
            apps = [a for a in apps if q in a["name"].lower() or q in a["id"].lower()]
        return {"ok": True, "apps": [{"name": a["name"], "id": a["id"]} for a in apps[:limit]]}

    def list_browsers(self) -> dict[str, Any]:
        """List installed web browsers (.desktop files) and the current default browser."""
        dirs = [
            Path("/usr/share/applications"),
            Path("/usr/local/share/applications"),
            Path.home() / ".local/share/applications",
            Path("/var/lib/flatpak/exports/share/applications"),
            Path.home() / ".local/share/flatpak/exports/share/applications",
        ]
        browsers: list[dict[str, str]] = []
        seen: set[str] = set()
        for d in dirs:
            if not d.is_dir():
                continue
            for df in sorted(d.glob("*.desktop")):
                try:
                    cp = configparser.ConfigParser(interpolation=None)
                    cp.read(df, encoding="utf-8")
                    if "Desktop Entry" not in cp:
                        continue
                    sec = cp["Desktop Entry"]
                    cats = sec.get("Categories", "")
                    mimes = sec.get("MimeType", "")
                    if "WebBrowser" not in cats and "x-scheme-handler/http" not in mimes:
                        continue
                    name = sec.get("Name", df.stem).strip()
                    desktop_id = df.name
                    if desktop_id not in seen:
                        seen.add(desktop_id)
                        browsers.append({"name": name, "desktop_id": desktop_id})
                except Exception:
                    continue
        rc, cur, _ = _run(["xdg-settings", "get", "default-web-browser"])
        return {
            "ok": True,
            "current_default": cur.strip() if rc == 0 else "unknown",
            "browsers": browsers,
        }

    def set_default_browser(self, browser_name: str) -> dict[str, Any]:
        """Programmatically set the Linux default web browser without clicking any GUI buttons."""
        info = self.list_browsers()
        q = browser_name.lower().strip()
        browsers = info.get("browsers") or []
        match = next(
            (
                b
                for b in browsers
                if b["desktop_id"].lower() == q or b["name"].lower() == q
            ),
            None,
        )
        if match is None:
            match = next(
                (
                    b
                    for b in browsers
                    if q in b["name"].lower() or q in b["desktop_id"].lower()
                ),
                None,
            )
        if match is None:
            return {
                "ok": False,
                "error": f"Browser '{browser_name}' not found. Installed: {[b['name'] for b in browsers]}",
            }
        desktop_id = match["desktop_id"]
        rc1, _, err1 = _run(["xdg-settings", "set", "default-web-browser", desktop_id])
        rc2, _, err2 = _run(
            [
                "xdg-mime",
                "default",
                desktop_id,
                "x-scheme-handler/http",
                "x-scheme-handler/https",
                "text/html",
            ]
        )
        if rc1 == 0 or rc2 == 0:
            _, verify, _ = _run(["xdg-settings", "get", "default-web-browser"])
            return {
                "ok": True,
                "browser": match["name"],
                "desktop_id": desktop_id,
                "verified_default": verify.strip(),
            }
        return {"ok": False, "error": err1 or err2 or "Failed to update default browser"}

    def get_max_temperature(self) -> float | None:
        if psutil is not None and hasattr(psutil, "sensors_temperatures"):
            try:
                temps = psutil.sensors_temperatures() or {}
                vals = [
                    entry.current
                    for entries in temps.values()
                    for entry in entries
                    if getattr(entry, "current", None) is not None and 0 < entry.current < 150
                ]
                if vals:
                    return round(max(vals), 1)
            except Exception:
                pass
        return None

    def list_open_windows(self) -> dict[str, Any]:
        """List currently running desktop GUI applications and visible window titles (fast, no screenshot needed)."""
        gui_apps: dict[str, dict[str, Any]] = {}
        # Map known process/cmdline tokens to clean human app names
        known = [
            ("google-chrome", "Google Chrome"),
            ("com.google.chrome", "Google Chrome"),
            ("chromium", "Chromium"),
            ("firefox", "Firefox"),
            ("brave", "Brave"),
            ("antigravity", "Antigravity"),
            ("code", "VS Code"),
            ("cursor", "Cursor"),
            ("spotify", "Spotify"),
            ("teams", "Microsoft Teams"),
            ("slack", "Slack"),
            ("discord", "Discord"),
            ("cosmic-term", "COSMIC Terminal"),
            ("gnome-terminal", "Terminal"),
            ("alacritty", "Alacritty"),
            ("kitty", "Kitty"),
            ("cosmic-files", "Files"),
            ("nautilus", "Files"),
            ("obsidian", "Obsidian"),
            ("postman", "Postman"),
            ("vlc", "VLC"),
        ]
        if psutil is not None:
            for p in psutil.process_iter(["pid", "name", "cmdline"]):
                try:
                    pname = (p.info.get("name") or "").lower()
                    cmd = " ".join(p.info.get("cmdline") or []).lower()
                    if not pname:
                        continue
                    # Ignore headless/MCP helper processes when checking if the user's real Chrome window is open
                    if "--headless" in cmd or "chrome-devtools-mcp" in cmd:
                        continue
                    for token, label in known:
                        if pname == token or token in pname or (token in ("com.google.chrome", "google-chrome") and token in cmd):
                            entry = gui_apps.setdefault(label, {"app": label, "process_count": 0, "pids": []})
                            entry["process_count"] += 1
                            if len(entry["pids"]) < 3:
                                entry["pids"].append(p.info["pid"])
                            break
                except Exception:
                    continue

        windows: list[dict[str, str]] = []
        # 1. Wayland-native AT-SPI2 window enumeration (sees hidden, background & other-workspace windows!)
        try:
            import gi

            gi.require_version("Atspi", "2.0")
            from gi.repository import Atspi

            desktop = Atspi.get_desktop(0)
            for i in range(min(desktop.get_child_count(), 30)):
                app = desktop.get_child_at_index(i)
                if not app:
                    continue
                aname = (app.get_name() or "").strip()
                for j in range(min(app.get_child_count(), 12)):
                    w = app.get_child_at_index(j)
                    if not w:
                        continue
                    title = (w.get_name() or "").strip()
                    if title:
                        windows.append({"app": aname, "title": title[:160], "source": "atspi2"})
        except Exception:
            pass

        # 2. X11/XWayland fallback via wmctrl
        if not windows and shutil.which("wmctrl"):
            rc, out, _ = _run(["wmctrl", "-lp"], timeout=2.0)
            if rc == 0:
                for line in out.splitlines():
                    parts = line.split(None, 4)
                    if len(parts) >= 5:
                        windows.append({"id": parts[0], "pid": parts[2], "title": parts[4].strip(), "source": "wmctrl"})

        return {
            "ok": True,
            "running_gui_apps": sorted(gui_apps.values(), key=lambda x: x["app"]),
            "chrome_is_open": "Google Chrome" in gui_apps,
            "windows": windows[:25],
            "note": "Desktop windows/apps are OS applications (e.g. Chrome, VS Code, Terminal); browser tabs live inside Chrome.",
        }

    def get_top_processes(self, limit: int = 8, sort_by: str = "memory") -> dict[str, Any]:
        if psutil is None:
            return {"ok": False, "error": "psutil not available"}
        procs: list[dict[str, Any]] = []
        for p in psutil.process_iter(["pid", "name", "cpu_percent", "memory_info"]):
            try:
                mi = p.info.get("memory_info")
                mem_mb = round((mi.rss / (1024 * 1024)), 1) if mi else 0.0
                procs.append(
                    {
                        "pid": p.info["pid"],
                        "name": p.info.get("name") or "?",
                        "cpu_percent": round(float(p.info.get("cpu_percent") or 0.0), 1),
                        "memory_mb": mem_mb,
                    }
                )
            except Exception:
                continue
        key = "cpu_percent" if sort_by == "cpu" else "memory_mb"
        procs.sort(key=lambda x: x[key], reverse=True)
        return {"ok": True, "sort_by": sort_by, "processes": procs[: max(1, min(25, int(limit)))]}

    def analyze_disk_usage(self, max_entries: int = 10) -> dict[str, Any]:
        """Fast read-only breakdown of disk free space and safe cache targets."""
        home = Path.home()
        info: dict[str, Any] = {"ok": True}
        if psutil is not None:
            du = psutil.disk_usage(str(home))
            info["disk"] = {
                "total_gb": round(du.total / (1024**3), 2),
                "used_gb": round(du.used / (1024**3), 2),
                "free_gb": round(du.free / (1024**3), 2),
                "percent": du.percent,
            }

        safe_cache_targets = {
            "pip_cache": home / ".cache/pip",
            "npm_cache": home / ".npm/_cacache",
            "yarn_cache": home / ".cache/yarn",
            "uv_cache": home / ".cache/uv",
            "huggingface_cache": home / ".cache/huggingface",
            "thumbnails": home / ".cache/thumbnails",
            "trash": home / ".local/share/Trash/files",
        }
        caches: list[dict[str, Any]] = []
        for label, cpath in safe_cache_targets.items():
            if cpath.exists():
                rc, out, _ = _run(["du", "-sm", str(cpath)], timeout=8.0)
                if rc == 0 and out:
                    try:
                        mb = int(out.split()[0])
                        if mb > 0:
                            caches.append({"target": label, "path": str(cpath), "size_mb": mb})
                    except ValueError:
                        pass
        caches.sort(key=lambda x: x["size_mb"], reverse=True)
        info["safe_caches"] = caches[:max_entries]

        # Top home folders (fast bounded timeout)
        rc, out, _ = _run(["du", "-xm", "--max-depth=1", str(home)], timeout=12.0)
        top_dirs: list[dict[str, Any]] = []
        if rc == 0 and out:
            for line in out.splitlines():
                parts = line.split("\t", 1)
                if len(parts) == 2 and parts[0].isdigit() and parts[1] != str(home):
                    top_dirs.append({"path": parts[1], "size_mb": int(parts[0])})
            top_dirs.sort(key=lambda x: x["size_mb"], reverse=True)
        info["top_home_dirs"] = top_dirs[:max_entries]
        return info

    def safe_clean_caches(self, targets: list[str]) -> dict[str, Any]:
        """Strictly allowlisted cache cleanup (only clears explicitly requested safe cache targets)."""
        home = Path.home()
        allowlist = {
            "pip_cache": home / ".cache/pip",
            "npm_cache": home / ".npm/_cacache",
            "yarn_cache": home / ".cache/yarn",
            "uv_cache": home / ".cache/uv",
            "thumbnails": home / ".cache/thumbnails",
            "trash": home / ".local/share/Trash/files",
        }
        cleaned: list[dict[str, Any]] = []
        errors: list[str] = []
        for t in targets:
            if t not in allowlist:
                errors.append(f"Refused unknown/unsafe target: {t}")
                continue
            p = allowlist[t]
            if not p.exists():
                continue
            try:
                before_rc, before_out, _ = _run(["du", "-sm", str(p)], timeout=6.0)
                before_mb = int(before_out.split()[0]) if before_rc == 0 and before_out else 0
                for child in list(p.iterdir()):
                    if child.is_dir() and not child.is_symlink():
                        shutil.rmtree(child, ignore_errors=True)
                    else:
                        child.unlink(missing_ok=True)
                cleaned.append({"target": t, "freed_approx_mb": before_mb})
            except Exception as exc:
                errors.append(f"{t}: {exc}")
        return {"ok": len(errors) == 0, "cleaned": cleaned, "errors": errors}

    def capture_screenshot(self) -> dict[str, Any]:
        """Capture a screenshot on Wayland (COSMIC/grim/gnome) or X11 (scrot/import)."""
        import tempfile

        with tempfile.TemporaryDirectory(prefix="pgb-shot-") as tmp:
            out_path = Path(tmp) / "screen.png"
            candidates: list[list[str]] = []
            if shutil.which("grim"):
                candidates.append(["grim", str(out_path)])
            if shutil.which("cosmic-screenshot"):
                candidates.append(["cosmic-screenshot", "--interactive=false", "--save-dir", tmp])
            if shutil.which("gnome-screenshot"):
                candidates.append(["gnome-screenshot", "-f", str(out_path)])
            if shutil.which("scrot"):
                candidates.append(["scrot", str(out_path)])
            if shutil.which("import"):
                candidates.append(["import", "-window", "root", str(out_path)])

            for cmd in candidates:
                rc, _, _ = _run(cmd, timeout=8.0)
                if rc == 0:
                    img = out_path
                    if not img.exists():
                        pngs = sorted(Path(tmp).glob("*.png"))
                        if pngs:
                            img = pngs[0]
                    if img.exists():
                        data = img.read_bytes()
                        if len(data) > 10 * 1024 * 1024:
                            return {"ok": False, "error": "Screenshot exceeds 10MB limit"}
                        return {
                            "ok": True,
                            "mime": "image/png",
                            "size": len(data),
                            "data_b64": base64.b64encode(data).decode("ascii"),
                        }
            return {
                "ok": False,
                "error": "No screenshot tool succeeded (install 'grim' on Wayland or 'scrot' on X11)",
            }


class InputController:
    """Remote touchpad & keyboard injection supporting native /dev/uinput, Wayland (ydotool/wtype), and X11 (xdotool)."""

    def __init__(self) -> None:
        self._uinput = _UInputVirtualDevice()

    def backend_info(self) -> dict[str, Any]:
        return {
            "session_type": os.environ.get("XDG_SESSION_TYPE", "unknown"),
            "uinput": self._uinput.is_available(),
            "ydotool": bool(shutil.which("ydotool")),
            "wtype": bool(shutil.which("wtype")),
            "xdotool": bool(shutil.which("xdotool")),
        }

    def mouse_move(self, dx: int, dy: int) -> dict[str, Any]:
        dx, dy = int(dx), int(dy)
        if self._uinput.is_available():
            try:
                self._uinput.mouse_move(dx, dy)
                return {"ok": True, "backend": "uinput"}
            except OSError as exc:
                pass
        if shutil.which("ydotool"):
            rc, _, err = _run(["ydotool", "mousemove", "--", str(dx), str(dy)])
            return {"ok": rc == 0, "error": err or None}
        if shutil.which("xdotool"):
            rc, _, err = _run(["xdotool", "mousemove_relative", "--", str(dx), str(dy)])
            return {"ok": rc == 0, "error": err or None}
        return {
            "ok": False,
            "error": "No input backend available (/dev/uinput, ydotool, or xdotool)",
        }

    def mouse_click(self, button: str = "left", double: bool = False) -> dict[str, Any]:
        btn_map_ydo = {"left": "0xC0", "right": "0xC1", "middle": "0xC2"}
        btn_map_xdo = {"left": "1", "middle": "2", "right": "3"}
        if button not in btn_map_xdo:
            return {"ok": False, "error": f"Unknown button: {button}"}
        if self._uinput.is_available():
            try:
                self._uinput.mouse_click(button, double=double)
                return {"ok": True, "backend": "uinput"}
            except OSError:
                pass
        count = 2 if double else 1
        if shutil.which("ydotool"):
            args = ["ydotool", "click"]
            if double:
                args += ["--repeat", "2"]
            args.append(btn_map_ydo[button])
            rc, _, err = _run(args)
            return {"ok": rc == 0, "error": err or None}
        if shutil.which("xdotool"):
            rc, _, err = _run(["xdotool", "click", "--repeat", str(count), btn_map_xdo[button]])
            return {"ok": rc == 0, "error": err or None}
        return {"ok": False, "error": "No input backend available (/dev/uinput, ydotool, or xdotool)"}

    def mouse_scroll(self, dy: int) -> dict[str, Any]:
        dy = int(dy)
        if self._uinput.is_available():
            try:
                self._uinput.mouse_scroll(dy)
                return {"ok": True, "backend": "uinput"}
            except OSError:
                pass
        if shutil.which("ydotool"):
            rc, _, err = _run(["ydotool", "mousemove", "-w", "--", "0", str(dy)])
            return {"ok": rc == 0, "error": err or None}
        if shutil.which("xdotool"):
            btn = "4" if dy > 0 else "5"
            rc, _, err = _run(["xdotool", "click", "--repeat", str(max(1, abs(dy))), btn])
            return {"ok": rc == 0, "error": err or None}
        return {"ok": False, "error": "No input backend available (/dev/uinput, ydotool, or xdotool)"}

    def type_text(self, text: str) -> dict[str, Any]:
        text = text[:1000]
        if self._uinput.is_available():
            try:
                self._uinput.type_text(text)
                return {"ok": True, "backend": "uinput"}
            except OSError:
                pass
        if shutil.which("wtype"):
            rc, _, err = _run(["wtype", "--", text])
            return {"ok": rc == 0, "error": err or None}
        if shutil.which("ydotool"):
            rc, _, err = _run(["ydotool", "type", "--", text])
            return {"ok": rc == 0, "error": err or None}
        if shutil.which("xdotool"):
            rc, _, err = _run(["xdotool", "type", "--clearmodifiers", "--", text])
            return {"ok": rc == 0, "error": err or None}
        return {"ok": False, "error": "No input backend available (/dev/uinput, wtype, ydotool, or xdotool)"}

    def key_combo(self, combo: str) -> dict[str, Any]:
        if not re.fullmatch(r"[A-Za-z0-9_+ -]{1,40}", combo):
            return {"ok": False, "error": "Invalid key combo"}
        if self._uinput.is_available():
            try:
                if self._uinput.key_combo(combo):
                    return {"ok": True, "backend": "uinput"}
            except OSError:
                pass
        if shutil.which("xdotool"):
            rc, _, err = _run(["xdotool", "key", combo])
            return {"ok": rc == 0, "error": err or None}
        return {
            "ok": False,
            "error": "Key combos need /dev/uinput, xdotool (X11), or ydotool on Wayland",
        }


class ClipboardFileController:
    """Clipboard sync + strictly sandboxed file browser & chunked transfer."""

    def __init__(self, root_dir: Path | None = None):
        self.root_dir = (root_dir or Path.home()).resolve()

    def _safe_path(self, rel_or_abs: str) -> Path:
        raw = Path(os.path.expanduser(rel_or_abs))
        target = raw.resolve() if raw.is_absolute() else (self.root_dir / raw).resolve()
        try:
            target.relative_to(self.root_dir)
        except ValueError as exc:
            raise PermissionError(f"Path outside allowed root {self.root_dir}") from exc
        return target

    def clipboard_get(self) -> dict[str, Any]:
        if shutil.which("wl-paste"):
            rc, out, err = _run(["wl-paste", "--no-newline"])
            return {"ok": rc == 0, "text": out, "error": err or None}
        if shutil.which("xclip"):
            rc, out, err = _run(["xclip", "-o", "-selection", "clipboard"])
            return {"ok": rc == 0, "text": out, "error": err or None}
        if shutil.which("xsel"):
            rc, out, err = _run(["xsel", "-ob"])
            return {"ok": rc == 0, "text": out, "error": err or None}
        return {
            "ok": False,
            "text": "",
            "error": "Install 'wl-clipboard' (Wayland) or 'xclip' (X11) for clipboard sync",
        }

    def clipboard_set(self, text: str) -> dict[str, Any]:
        text = text[:100_000]
        if shutil.which("wl-copy"):
            rc, _, err = _run(["wl-copy"], input_text=text)
            return {"ok": rc == 0, "error": err or None}
        if shutil.which("xclip"):
            rc, _, err = _run(["xclip", "-i", "-selection", "clipboard"], input_text=text)
            return {"ok": rc == 0, "error": err or None}
        if shutil.which("xsel"):
            rc, _, err = _run(["xsel", "-ib"], input_text=text)
            return {"ok": rc == 0, "error": err or None}
        return {
            "ok": False,
            "error": "Install 'wl-clipboard' (Wayland) or 'xclip' (X11) for clipboard sync",
        }

    def list_dir(self, path: str = "") -> dict[str, Any]:
        try:
            target = self._safe_path(path or ".")
            if not target.is_dir():
                return {"ok": False, "error": "Not a directory"}
            entries = []
            for item in sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))[:200]:
                try:
                    st = item.stat()
                    entries.append(
                        {
                            "name": item.name,
                            "path": str(item.relative_to(self.root_dir)),
                            "is_dir": item.is_dir(),
                            "size": st.st_size if item.is_file() else 0,
                            "mtime": int(st.st_mtime),
                        }
                    )
                except OSError:
                    continue
            rel = str(target.relative_to(self.root_dir))
            return {"ok": True, "cwd": "" if rel == "." else rel, "entries": entries}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def search_files(self, query: str, path: str = "", limit: int = 25) -> dict[str, Any]:
        try:
            base = self._safe_path(path or ".")
            q = query.lower().strip()
            matches = []
            for root, dirs, files in os.walk(base):
                # Skip heavy hidden/cache dirs
                dirs[:] = [d for d in dirs if not d.startswith(".") and d not in ("node_modules", "__pycache__")]
                for fname in files:
                    if q in fname.lower():
                        p = Path(root) / fname
                        matches.append(str(p.relative_to(self.root_dir)))
                        if len(matches) >= limit:
                            return {"ok": True, "matches": matches, "truncated": True}
            return {"ok": True, "matches": matches, "truncated": False}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def read_file_chunk(self, path: str, offset: int = 0, length: int = 262_144) -> dict[str, Any]:
        try:
            target = self._safe_path(path)
            if not target.is_file():
                return {"ok": False, "error": "File not found"}
            length = max(1, min(2 * 1024 * 1024, int(length)))
            size = target.stat().st_size
            with target.open("rb") as fh:
                fh.seek(max(0, int(offset)))
                chunk = fh.read(length)
            return {
                "ok": True,
                "path": str(target.relative_to(self.root_dir)),
                "offset": offset,
                "total_size": size,
                "eof": offset + len(chunk) >= size,
                "data_b64": base64.b64encode(chunk).decode("ascii"),
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

    def write_file_chunk(
        self, path: str, data_b64: str, offset: int = 0, truncate: bool = False
    ) -> dict[str, Any]:
        try:
            target = self._safe_path(path)
            target.parent.mkdir(parents=True, exist_ok=True)
            raw = base64.b64decode(data_b64)
            mode = "wb" if truncate or not target.exists() else "r+b"
            with target.open(mode) as fh:
                fh.seek(max(0, int(offset)))
                fh.write(raw)
            return {
                "ok": True,
                "path": str(target.relative_to(self.root_dir)),
                "written": len(raw),
                "total_size": target.stat().st_size,
            }
        except Exception as exc:
            return {"ok": False, "error": str(exc)}


class TerminalController:
    """Guarded shell execution with timeout, output cap, and destructive pattern blocks."""

    BLOCKED_PATTERNS = [
        r"\brm\s+(-[a-zA-Z]*[rf][a-zA-Z]*\s+)+(/(\s|$)|/\*|\*|~(\s|$|/))",
        r"\bmkfs(\.[a-z0-9]+)?\b",
        r"\bdd\s+.*\bof=/dev/",
        r":\(\)\s*\{\s*:\|:\s*&\s*\}\s*;:",
        r"\bchmod\s+-R\s+777\s+/(\s|$)",
        r"\b(shutdown|reboot|poweroff|init\s+0)\b",
    ]

    def __init__(self, default_cwd: Path | None = None):
        self.default_cwd = (default_cwd or Path.home()).resolve()

    def run_command(
        self,
        command: str,
        cwd: str | None = None,
        timeout: float = 20.0,
        allow_dangerous: bool = False,
    ) -> dict[str, Any]:
        cmd = command.strip()
        if not cmd:
            return {"ok": False, "error": "Empty command"}

        if not allow_dangerous:
            for pat in self.BLOCKED_PATTERNS:
                if re.search(pat, cmd):
                    return {
                        "ok": False,
                        "blocked": True,
                        "error": f"Command blocked by laptop safety guardrail (matched policy: {pat})",
                    }

        work_dir = Path(os.path.expanduser(cwd)).resolve() if cwd else self.default_cwd
        if not work_dir.is_dir():
            work_dir = self.default_cwd

        try:
            from .devops import classify_command_risk, redact_secrets

            risk_tier, _ = classify_command_risk(cmd)
            proc = subprocess.run(
                ["/bin/bash", "-lc", cmd],
                cwd=str(work_dir),
                capture_output=True,
                text=True,
                timeout=max(1.0, min(60.0, float(timeout))),
                check=False,
            )
            safe_out = redact_secrets(proc.stdout[:16_000])
            safe_err = redact_secrets(proc.stderr[:8_000])
            return {
                "ok": proc.returncode == 0,
                "exit_code": proc.returncode,
                "risk_tier": risk_tier,
                "cwd": str(work_dir),
                "stdout": safe_out,
                "stderr": safe_err,
                "truncated": len(proc.stdout) > 16_000 or len(proc.stderr) > 8_000,
            }
        except subprocess.TimeoutExpired:
            return {"ok": False, "exit_code": 124, "error": f"Timed out after {timeout}s"}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}
