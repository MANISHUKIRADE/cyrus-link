"""
Chrome Controller, In-App Automation & Cross-App Communication Bridge for Cyrus Link.

Provides:
1. Direct Google Chrome Control (`chrome_control`):
   - Open tabs inside your real Flatpak/native Google Chrome window
   - Instant Google / YouTube / GitHub search tabs
   - Read-only search of your real Chrome Bookmarks & History (supports Flatpak & native profiles, never locks DB)
   - Live Chrome DevTools Protocol (CDP 127.0.0.1:9222) tab list / activate / close when remote debugging is active
2. In-App Actions (`app_interact`):
   - Type text, press keyboard shortcuts (ctrl+l, ctrl+t, ctrl+v, Return, etc.), and scroll inside focused desktop apps
   - Uses `wtype` (Wayland), `xdotool` (X11/XWayland), or `ydotool` automatically
3. Cross-App Communication Pipe (`cross_app_pipe`):
   - Share & pipe text/snippets between Chrome, Clipboard (wl-copy/xclip/GTK fallback), Editor (antigravity/code/xdg-open), Terminal, Knowledge Graph, and Pixel
   - Open files at exact line numbers in your editor, or copy+focus+paste into another running app
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .devops import redact_secrets


class AppBridgeController:
    """Native Google Chrome, in-app action, and cross-app communication controller."""

    def __init__(self, workspace_root: Path | None = None, file_ctrl: Any = None, system_ctrl: Any = None):
        self.workspace_root = (workspace_root or Path.home()).resolve()
        self.file_ctrl = file_ctrl
        self.system_ctrl = system_ctrl

    @staticmethod
    def _detect_chrome_bin() -> list[str]:
        flatpak_wrap = Path.home() / ".local/share/flatpak/exports/bin/com.google.Chrome"
        if flatpak_wrap.is_file():
            return [str(flatpak_wrap)]
        for name in ("google-chrome", "google-chrome-stable"):
            found = shutil.which(name)
            if found:
                return [found]
        if shutil.which("flatpak"):
            return ["flatpak", "run", "com.google.Chrome"]
        return []

    @staticmethod
    def _chrome_profile_dir() -> Path | None:
        candidates = [
            Path.home() / ".var/app/com.google.Chrome/config/google-chrome/Default",
            Path.home() / ".config/google-chrome/Default",
            Path.home() / ".config/chromium/Default",
        ]
        for p in candidates:
            if p.is_dir():
                return p
        return None

    @staticmethod
    def _cdp_get(path: str, port: int = 9222, timeout: float = 1.5) -> Any | None:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(f"http://127.0.0.1:{port}{path}", timeout=timeout) as r:
                raw = r.read().decode("utf-8", errors="replace")
                return json.loads(raw) if raw.strip().startswith(("[", "{")) else raw
        except Exception:
            return None

    # --- 1. Direct Google Chrome Control ---
    def chrome_control(self, action: str = "list_tabs", query: str = "", url: str = "") -> dict[str, Any]:
        act = action.lower().strip()
        chrome_cmd = self._detect_chrome_bin()

        if act == "list_tabs":
            tabs = self._cdp_get("/json/list")
            if isinstance(tabs, list):
                pages = [
                    {"id": t.get("id", ""), "title": t.get("title", ""), "url": t.get("url", "")}
                    for t in tabs
                    if t.get("type") == "page"
                ]
                return {"ok": True, "cdp_connected": True, "count": len(pages), "tabs": pages[:30]}
            # Fallback: report running Chrome + recent history titles
            hist = self._search_history("", limit=6)
            return {
                "ok": True,
                "cdp_connected": False,
                "tabs": [],
                "recent_history": hist.get("results", []),
                "note": "Chrome remote-debugging port (9222) is not open on this Chrome session; use chrome-devtools MCP for interactive browser automation or recent_history/bookmarks for your real Chrome profile.",
            }

        if act == "open_tab":
            target_url = (url or query).strip()
            if not target_url:
                return {"ok": False, "error": "URL is required for open_tab"}
            if not re.match(r"^https?://", target_url, flags=re.IGNORECASE):
                target_url = "https://" + target_url
            if chrome_cmd:
                subprocess.Popen(chrome_cmd + [target_url], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
                return {"ok": True, "opened_in": "Google Chrome", "url": target_url}
            if self.system_ctrl is not None:
                return self.system_ctrl.open_target(target_url)
            return {"ok": False, "error": "Google Chrome executable not found"}

        if act in ("search_google", "search_youtube", "search_github"):
            q = (query or url).strip()
            if not q:
                return {"ok": False, "error": "Search query is required"}
            enc = urllib.parse.quote_plus(q)
            if act == "search_youtube":
                dest = f"https://www.youtube.com/results?search_query={enc}"
            elif act == "search_github":
                dest = f"https://github.com/search?q={enc}"
            else:
                dest = f"https://www.google.com/search?q={enc}"
            return self.chrome_control("open_tab", url=dest)

        if act in ("activate_tab", "close_tab"):
            tabs = self._cdp_get("/json/list")
            if not isinstance(tabs, list):
                return {"ok": False, "error": "Chrome CDP (port 9222) is not active; cannot switch/close tabs directly without CDP."}
            low = (query or url).lower().strip()
            match = next(
                (t for t in tabs if t.get("type") == "page" and (low in str(t.get("title", "")).lower() or low in str(t.get("url", "")).lower())),
                None,
            )
            if not match:
                return {"ok": False, "error": f"No open Chrome tab matched '{query}'."}
            tid = match["id"]
            ep = f"/json/activate/{tid}" if act == "activate_tab" else f"/json/close/{tid}"
            self._cdp_get(ep)
            return {"ok": True, "action": act, "title": match.get("title", ""), "url": match.get("url", "")}

        if act == "bookmarks":
            return self._search_bookmarks(query)

        if act == "history":
            return self._search_history(query)

        return {"ok": False, "error": "Supported actions: list_tabs, open_tab, search_google, search_youtube, search_github, activate_tab, close_tab, bookmarks, history"}

    def _search_bookmarks(self, query: str = "", limit: int = 15) -> dict[str, Any]:
        prof = self._chrome_profile_dir()
        if not prof or not (prof / "Bookmarks").is_file():
            return {"ok": False, "error": "Chrome Bookmarks file not found", "results": []}
        try:
            data = json.loads((prof / "Bookmarks").read_text(encoding="utf-8", errors="replace"))
        except Exception as exc:
            return {"ok": False, "error": str(exc), "results": []}
        low = query.lower().strip()
        found: list[dict[str, str]] = []

        def _walk(node: Any) -> None:
            if not isinstance(node, dict) or len(found) >= limit:
                return
            if node.get("type") == "url":
                name = str(node.get("name", ""))
                u = str(node.get("url", ""))
                if not low or low in name.lower() or low in u.lower():
                    found.append({"title": name[:120], "url": u[:300]})
            for ch in node.get("children") or []:
                _walk(ch)

        for root in (data.get("roots") or {}).values():
            _walk(root)
        return {"ok": True, "count": len(found), "results": found}

    def _search_history(self, query: str = "", limit: int = 12) -> dict[str, Any]:
        prof = self._chrome_profile_dir()
        hist_src = (prof / "History") if prof else None
        if not hist_src or not hist_src.is_file():
            return {"ok": False, "error": "Chrome History database not found", "results": []}
        # Copy to a temp file so we NEVER lock Chrome's live SQLite DB
        tmp_path = None
        try:
            with tempfile.NamedTemporaryFile(prefix="cyrus-chist-", suffix=".sqlite", delete=False) as tf:
                tmp_path = Path(tf.name)
            shutil.copy2(hist_src, tmp_path)
            conn = sqlite3.connect(str(tmp_path), timeout=3.0)
            low = query.strip()
            if low:
                like = f"%{low}%"
                rows = conn.execute(
                    "SELECT title, url, visit_count FROM urls WHERE title LIKE ? OR url LIKE ? "
                    "ORDER BY last_visit_time DESC LIMIT ?",
                    (like, like, max(1, min(30, limit))),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT title, url, visit_count FROM urls ORDER BY last_visit_time DESC LIMIT ?",
                    (max(1, min(30, limit)),),
                ).fetchall()
            conn.close()
            results = [{"title": str(r[0] or "")[:120], "url": str(r[1] or "")[:300], "visits": int(r[2] or 0)} for r in rows]
            return {"ok": True, "count": len(results), "results": results}
        except Exception as exc:
            return {"ok": False, "error": str(exc), "results": []}
        finally:
            if tmp_path:
                tmp_path.unlink(missing_ok=True)

    # --- 2. In-App Keyboard / Shortcut / Scroll Actions ---
    def app_interact(self, action: str, text: str = "", keys: str = "", scroll_dy: int = 0) -> dict[str, Any]:
        act = action.lower().strip()
        if act == "type":
            if not text:
                return {"ok": False, "error": "text is required"}
            if shutil.which("wtype"):
                rc = subprocess.run(["wtype", "--", text], check=False, timeout=5.0).returncode
                return {"ok": rc == 0, "backend": "wtype", "typed_len": len(text)}
            if shutil.which("xdotool"):
                rc = subprocess.run(["xdotool", "type", "--clearmodifiers", "--", text], check=False, timeout=5.0).returncode
                return {"ok": rc == 0, "backend": "xdotool", "typed_len": len(text)}
            if shutil.which("ydotool"):
                rc = subprocess.run(["ydotool", "type", text], check=False, timeout=5.0).returncode
                return {"ok": rc == 0, "backend": "ydotool", "typed_len": len(text)}
            return {
                "ok": False,
                "error": "No OS keystroke injector installed. Install 'wtype' (Wayland) or use Chrome DevTools MCP for web apps: sudo apt install -y wtype wl-clipboard wmctrl",
            }

        if act == "shortcut":
            combo = keys.strip()
            if not combo:
                return {"ok": False, "error": "keys is required (e.g. 'ctrl+l', 'ctrl+v', 'Return')"}
            if shutil.which("wtype"):
                parts = [p.strip() for p in combo.split("+") if p.strip()]
                cmd = ["wtype"]
                for mod in parts[:-1]:
                    cmd += ["-M", mod.lower()]
                key = parts[-1]
                if len(key) == 1:
                    cmd += [key]
                else:
                    cmd += ["-k", key]
                for mod in reversed(parts[:-1]):
                    cmd += ["-m", mod.lower()]
                rc = subprocess.run(cmd, check=False, timeout=4.0).returncode
                return {"ok": rc == 0, "backend": "wtype", "keys": combo}
            if shutil.which("xdotool"):
                rc = subprocess.run(["xdotool", "key", "--clearmodifiers", combo], check=False, timeout=4.0).returncode
                return {"ok": rc == 0, "backend": "xdotool", "keys": combo}
            return {
                "ok": False,
                "error": "No OS shortcut injector installed (install with: sudo apt install -y wtype wl-clipboard wmctrl). For web pages in Chrome, use chrome-devtools MCP press_key.",
            }

        if act == "scroll":
            dy = int(scroll_dy or 3)
            if shutil.which("xdotool"):
                btn = "5" if dy > 0 else "4"
                rc = subprocess.run(["xdotool", "click", "--repeat", str(min(15, abs(dy))), btn], check=False, timeout=4.0).returncode
                return {"ok": rc == 0, "backend": "xdotool", "dy": dy}
            return {"ok": False, "error": "Install wtype/xdotool for native desktop scrolling, or use Chrome DevTools MCP for browser pages."}

        return {"ok": False, "error": "Supported actions: type, shortcut, scroll"}

    # --- 3. Cross-App Communication & Data Pipe ---
    def _set_clipboard_any(self, text: str) -> tuple[bool, str]:
        if self.file_ctrl is not None:
            r = self.file_ctrl.clipboard_set(text)
            if r.get("ok"):
                return True, "file_ctrl"
        for cmd in (["wl-copy"], ["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"]):
            if shutil.which(cmd[0]):
                p = subprocess.run(cmd, input=text, text=True, check=False, timeout=3.0)
                if p.returncode == 0:
                    return True, cmd[0]
        return False, "no_clipboard_tool"

    def cross_app_pipe(
        self,
        action: str,
        target_app: str = "",
        text: str = "",
        file_path: str = "",
        line: int = 0,
        press_enter: bool = False,
    ) -> dict[str, Any]:
        """Pipe data, snippets, URLs, or files seamlessly between desktop apps."""
        act = action.lower().strip()

        if act == "open_in_editor":
            target = Path(os.path.expanduser(file_path)).resolve() if file_path else None
            if not target and text:
                scratch_dir = self.workspace_root / ".cyrus-notes"
                scratch_dir.mkdir(parents=True, exist_ok=True)
                target = scratch_dir / f"note-{int(time.time())}.md"
                target.write_text(text, encoding="utf-8")
            if not target or not target.exists():
                return {"ok": False, "error": "Provide an existing file_path or text snippet to open in editor."}
            loc = f"{target}:{int(line)}" if int(line) > 0 else str(target)
            for ed in ("antigravity", "code", "cursor", "xdg-open"):
                if shutil.which(ed):
                    args = [ed, "--goto", loc] if ed in ("code", "cursor") and int(line) > 0 else [ed, str(target)]
                    subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
                    return {"ok": True, "editor": ed, "path": str(target), "line": int(line)}
            return {"ok": False, "error": "No editor launcher found"}

        if act == "paste_to_app":
            if not text:
                return {"ok": False, "error": "text is required for paste_to_app"}
            ok_clip, clip_backend = self._set_clipboard_any(text)
            focused = False
            if target_app and shutil.which("wmctrl"):
                focused = subprocess.run(["wmctrl", "-a", target_app], check=False, timeout=3.0).returncode == 0
                time.sleep(0.25)
            pasted = self.app_interact("shortcut", keys="ctrl+v")
            if pasted.get("ok") and press_enter:
                time.sleep(0.1)
                self.app_interact("shortcut", keys="Return")
            return {
                "ok": ok_clip or pasted.get("ok", False),
                "clipboard_set": ok_clip,
                "clipboard_backend": clip_backend,
                "focused_app": target_app if focused else "",
                "pasted": pasted.get("ok", False),
                "note": "Text copied to clipboard." if not pasted.get("ok") else f"Pasted into {target_app or 'active app'}.",
            }

        if act == "open_and_copy":
            # Cross-app bridge: copy text/code/prompt to clipboard AND open the target app or URL
            ok_clip, clip_backend = self._set_clipboard_any(text) if text else (False, "skipped")
            opened: dict[str, Any] = {"ok": False}
            if target_app:
                if target_app.startswith(("http://", "https://")):
                    opened = self.chrome_control("open_tab", url=target_app)
                elif self.system_ctrl is not None:
                    opened = self.system_ctrl.open_target(target_app)
            return {
                "ok": bool(ok_clip or opened.get("ok")),
                "clipboard_set": ok_clip,
                "clipboard_backend": clip_backend,
                "opened": opened,
                "text_preview": redact_secrets(text)[:120],
            }

        return {"ok": False, "error": "Supported actions: open_in_editor, paste_to_app, open_and_copy"}
