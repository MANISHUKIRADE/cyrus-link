"""
Cyrus floating companion overlay (pure GTK3, no cairo bindings needed).

Design ("Midnight Signal", matching the web app):
- Compact 400px card anchored bottom-right, above whatever app you are using.
- No window chrome and no focus outline: the card never steals focus when it pops up,
  it only takes the keyboard when you click into the reply box.
- Glowing orb avatar that pulses in the colour of the current state, live equalizer bars,
  a tone chip (Curious, Calm...) instead of emojis, a purple "you" bubble, a clean reply,
  tool chips, a thin follow-up timer and a pill-shaped reply box.
- Fades in on wake / voice / alerts and fades out when the conversation is over.
"""

from __future__ import annotations

import json
import math
import os
import shutil
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path
from typing import Any

HUD_STATE_PATH = (
    Path("/dev/shm/cyrus_hud_state.json")
    if Path("/dev/shm").is_dir()
    else Path("/tmp/cyrus_hud_state.json")
)
LOCAL_API = "http://127.0.0.1:8764"


def publish_hud_state(
    state: str,
    assistant_name: str = "Cyrus",
    subtitle: str = "",
    user_text: str = "",
    reply_text: str = "",
    tools: list[str] | None = None,
    provider: str = "",
    mood: str = "warm",
    audio_level: float = 0.0,
    followup_until: float = 0.0,
    ttl_seconds: float = 16.0,
) -> None:
    """Atomically publish live HUD state to RAM disk (/dev/shm)."""
    payload = {
        "ts": time.time(),
        "state": state,  # idle | wake | listening | thinking | speaking | followup | alert
        "assistant_name": assistant_name,
        "subtitle": subtitle,
        "user_text": user_text[:400],
        "reply_text": reply_text[:2000],
        "tools": list(tools or [])[:4],
        "provider": provider,
        "mood": mood,  # warm | happy | curious | focused | calm | alert
        "audio_level": max(0.0, min(1.0, float(audio_level))),
        "followup_until": float(followup_until),
        "expires_at": time.time() + float(ttl_seconds) if state != "idle" else 0.0,
    }
    try:
        tmp = HUD_STATE_PATH.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
        os.replace(tmp, HUD_STATE_PATH)
    except OSError:
        pass


def _read_local_token() -> str:
    """Read the daemon's per-boot localhost auth token (chmod 600)."""
    candidates = [
        Path.home() / ".config" / "pixel-gemini-bridge" / "local_token",
    ]
    for p in candidates:
        try:
            if p.is_file():
                return p.read_text(encoding="utf-8").strip()
        except OSError:
            pass
    return ""


def _local_post(path: str, payload: dict[str, Any], timeout: float) -> dict[str, Any]:
    """POST to the daemon's localhost-only API (bypasses any desktop HTTP proxy)."""
    headers = {"Content-Type": "application/json", "X-Cyrus-Local": "1"}
    tok = _read_local_token()
    if tok:
        headers["X-Cyrus-Token"] = tok
    req = urllib.request.Request(
        f"{LOCAL_API}{path}",
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8") or "{}")


# State -> (accent RGB, label)
STATE_STYLE: dict[str, tuple[str, str]] = {
    "wake": ("103, 232, 249", "Listening"),
    "listening": ("103, 232, 249", "Listening"),
    "thinking": ("232, 121, 249", "Thinking"),
    "speaking": ("167, 139, 250", "Speaking"),
    "followup": ("244, 114, 182", "Still listening"),
    "alert": ("251, 191, 36", "Heads up"),
}
MOOD_LABELS = {
    "warm": "Warm", "happy": "Cheerful", "curious": "Curious", "focused": "Focused",
    "calm": "Calm", "alert": "Alert", "playful": "Playful", "empathetic": "Gentle", "excited": "Excited",
}
IDLE_CAPTIONS = {
    "wake": "Go ahead, I am listening.",
    "listening": "Go ahead, I am listening.",
    "thinking": "Working on it…",
    "followup": "Anything else? Just keep talking.",
}


def _build_css() -> bytes:
    pulses = []
    states = []
    for name, (rgb, _) in STATE_STYLE.items():
        pulses.append(
            f"""
@keyframes pulse-{name} {{
    0%   {{ box-shadow: 0 0 6px 0 rgba({rgb}, 0.45); }}
    50%  {{ box-shadow: 0 0 22px 4px rgba({rgb}, 0.75); }}
    100% {{ box-shadow: 0 0 6px 0 rgba({rgb}, 0.45); }}
}}"""
        )
        states.append(
            f"""
.state-{name} .orb-frame {{ animation: pulse-{name} 2.2s ease-in-out infinite; }}
.state-{name} .state-dot {{ color: rgb({rgb}); }}
.state-{name} .eq-bar {{ background-image: linear-gradient(180deg, rgb({rgb}), rgba({rgb}, 0.45)); }}
.state-{name} .glow-line {{ background-image: linear-gradient(90deg, rgba({rgb}, 0), rgba({rgb}, 0.85), rgba({rgb}, 0)); }}"""
        )
    base = """
window, .hud-root {
    background-color: transparent;
    background-image: none;
    border: none;
    box-shadow: none;
}
.hud-shell, .hud-shell * {
    font-family: "Inter", "Fira Sans", sans-serif;
    text-shadow: none;
    -gtk-icon-shadow: none;
}
.hud-shell {
    background-color: rgba(14, 10, 27, 0.97);
    background-image: linear-gradient(180deg, rgba(76, 46, 140, 0.30), rgba(14, 10, 27, 0) 46%);
    border-radius: 26px;
    border: none;
    padding: 0 16px 14px 16px;
    box-shadow: inset 0 1px rgba(255, 255, 255, 0.09), 0 16px 34px rgba(0, 0, 0, 0.55);
}
.glow-line { min-height: 1px; margin: 0 40px 12px 40px; }

.orb-frame { border-radius: 999px; padding: 2px; }
.hud-name { color: #f4f1ff; font-family: "Sora", "Inter", sans-serif; font-weight: 600; font-size: 11.5pt; }
.state-dot { font-size: 7pt; }
.hud-state { color: #d9d3ee; font-size: 9pt; font-weight: 500; }
.hud-provider { color: #7c7698; font-size: 9pt; }
.hud-tone {
    color: #c4b5fd; font-size: 7.5pt; font-weight: 700; letter-spacing: 1px;
    background-color: rgba(255, 255, 255, 0.06);
    border-radius: 999px; padding: 3px 9px;
}
.eq-bar { border-radius: 3px; min-width: 3px; }

button.hud-icon-btn {
    background-color: rgba(255, 255, 255, 0.05);
    background-image: none;
    border: none; box-shadow: none; outline: none;
    border-radius: 999px;
    min-width: 28px; min-height: 28px; padding: 0;
    color: #a9a2c2;
}
button.hud-icon-btn:hover { background-color: rgba(167, 139, 250, 0.22); color: #ffffff; }

.user-bubble {
    color: #ffffff;
    font-size: 9.6pt; font-weight: 500;
    background-image: linear-gradient(135deg, #8b5cf6, #c026d3);
    border-radius: 16px 16px 4px 16px;
    padding: 7px 12px;
}
.msg-bot { color: #ebe7f7; font-size: 10.4pt; }
.msg-caption { color: #8f88ab; font-size: 10pt; }
.meta-chip {
    color: #a9a2c2; font-size: 8pt; font-weight: 500;
    background-color: rgba(255, 255, 255, 0.05);
    border-radius: 999px; padding: 3px 9px;
}
.meta-chip.ok { color: #6ee7b7; }

scrolledwindow.hud-scroll, scrolledwindow.hud-scroll viewport { background: transparent; border: none; }
.hud-scroll scrollbar { background: transparent; border: none; }
.hud-scroll scrollbar slider { min-width: 4px; background-color: rgba(255, 255, 255, 0.16); border-radius: 4px; border: none; }

progressbar.followup trough { min-height: 2px; border-radius: 2px; background-color: rgba(255, 255, 255, 0.07); border: none; }
progressbar.followup progress { min-height: 2px; border-radius: 2px; background-image: linear-gradient(90deg, #8b5cf6, #e879f9); border: none; }

.input-pill {
    background-color: rgba(255, 255, 255, 0.06);
    border-radius: 999px;
    padding: 3px 3px 3px 14px;
    box-shadow: inset 0 0 0 1px rgba(255, 255, 255, 0.05);
}
entry.hud-entry {
    background-color: transparent; background-image: none;
    border: none; box-shadow: none; outline: none;
    color: #f4f1ff; caret-color: #c4b5fd;
    font-size: 10pt; min-height: 30px; padding: 0;
}
button.hud-send {
    background-image: linear-gradient(135deg, #8b5cf6, #c026d3);
    background-color: transparent;
    border: none; box-shadow: none; outline: none;
    border-radius: 999px;
    min-width: 32px; min-height: 32px; padding: 0;
    color: #ffffff;
}
button.hud-send:hover { background-image: linear-gradient(135deg, #9d74f8, #d946ef); }
"""
    return (base + "".join(pulses) + "".join(states)).encode("utf-8")


def _load_user_layer_shell() -> None:
    """Use a user-local gtk-layer-shell (extracted from the distro .deb, no root needed) if present."""
    import ctypes

    root = Path.home() / ".local/share/cyrus/layershell/usr/lib/x86_64-linux-gnu"
    lib = root / "libgtk-layer-shell.so.0"
    typelibs = root / "girepository-1.0"
    if not (lib.is_file() and typelibs.is_dir()):
        return
    try:
        ctypes.CDLL(str(lib), mode=ctypes.RTLD_GLOBAL)
    except OSError:
        return
    cur = os.environ.get("GI_TYPELIB_PATH", "")
    if str(typelibs) not in cur.split(":"):
        os.environ["GI_TYPELIB_PATH"] = f"{typelibs}:{cur}" if cur else str(typelibs)


def run_hud_overlay(demo: bool = False) -> None:
    """Launch the floating companion overlay."""
    _load_user_layer_shell()
    import gi

    # Wayland does not let ordinary windows position themselves or stay on top. Prefer the
    # layer-shell protocol when its GTK binding is installed; otherwise run through XWayland,
    # where we can anchor the card bottom-right and keep it above other apps.
    layer_shell_available = False
    try:
        gi.require_version("GtkLayerShell", "0.1")
        layer_shell_available = True
    except ValueError:
        pass
    if (
        not layer_shell_available
        and os.environ.get("DISPLAY")
        and os.environ.get("CYRUS_HUD_BACKEND", "x11") == "x11"
    ):
        os.environ["GDK_BACKEND"] = "x11"

    gi.require_version("Gtk", "3.0")
    gi.require_version("Gdk", "3.0")
    from gi.repository import Gdk, GdkPixbuf, GLib, Gtk

    layer_shell = None
    if layer_shell_available:
        try:
            from gi.repository import GtkLayerShell as _ls

            if _ls.is_supported():
                layer_shell = _ls
        except Exception:
            layer_shell = None

    orb_img_path = Path(__file__).resolve().parents[2] / "web-pwa" / "assets" / "cyrus-orb.jpg"

    # On login/boot, Wayland display may take 1-4s to become ready; wait cleanly instead of crashing.
    screen = Gdk.Screen.get_default()
    if screen is None:
        for _ in range(24):
            time.sleep(0.5)
            Gtk.init_check([])
            screen = Gdk.Screen.get_default()
            if screen is not None:
                break
    if screen is None:
        print("Cyrus HUD: graphical display not available yet; exiting for systemd retry.", flush=True)
        sys.exit(1)

    css_provider = Gtk.CssProvider()
    css_provider.load_from_data(_build_css())
    Gtk.StyleContext.add_provider_for_screen(
        screen, css_provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
    )

    CARD_W = 400
    MARGIN = 20
    N_BARS = 5

    def _round_orb(size: int):
        """Load the orb art, cropped to the sphere so it reads as a clean round avatar."""
        if not orb_img_path.is_file():
            return None
        full = GdkPixbuf.Pixbuf.new_from_file(str(orb_img_path))
        w, h = full.get_width(), full.get_height()
        crop = int(min(w, h) * 0.66)
        sub = full.new_subpixbuf((w - crop) // 2, (h - crop) // 2, crop, crop)
        return sub.scale_simple(size, size, GdkPixbuf.InterpType.HYPER)

    def _icon_button(icon: str, tooltip: str, css: str, size=Gtk.IconSize.MENU) -> Gtk.Button:
        btn = Gtk.Button()
        btn.set_image(Gtk.Image.new_from_icon_name(icon, size))
        btn.set_tooltip_text(tooltip)
        btn.set_relief(Gtk.ReliefStyle.NONE)
        btn.set_can_focus(False)
        btn.get_style_context().add_class(css)
        return btn

    class CyrusHudWindow(Gtk.Window):
        def __init__(self) -> None:
            super().__init__(type=Gtk.WindowType.TOPLEVEL)
            self.set_title("Cyrus")
            empty_bar = Gtk.Box()
            empty_bar.set_size_request(0, 0)
            self.set_titlebar(empty_bar)
            self.set_decorated(False)
            self.set_resizable(False)
            self.set_keep_above(True)
            self.set_skip_taskbar_hint(True)
            self.set_skip_pager_hint(True)
            self.set_type_hint(Gdk.WindowTypeHint.UTILITY)
            # Never grab focus when popping up -> no compositor focus outline, no stolen typing.
            self.set_accept_focus(False)
            self.set_focus_on_map(False)
            self.stick()
            self.set_app_paintable(True)
            self.set_gravity(Gdk.Gravity.SOUTH_EAST)

            screen = self.get_screen()
            visual = screen.get_rgba_visual()
            if visual and screen.is_composited():
                self.set_visual(visual)

            if layer_shell is not None:
                layer_shell.init_for_window(self)
                layer_shell.set_layer(self, layer_shell.Layer.OVERLAY)
                layer_shell.set_anchor(self, layer_shell.Edge.BOTTOM, True)
                layer_shell.set_anchor(self, layer_shell.Edge.RIGHT, True)
                layer_shell.set_margin(self, layer_shell.Edge.BOTTOM, MARGIN)
                layer_shell.set_margin(self, layer_shell.Edge.RIGHT, MARGIN)
                layer_shell.set_keyboard_mode(self, layer_shell.KeyboardMode.ON_DEMAND)

            self.phase = 0.0
            self.cur_state: dict[str, Any] = {"state": "idle"}
            self.last_mtime = 0.0
            self.manually_hidden_ts = 0.0
            self.visible_now = False
            self.opacity_now = 0.0
            self.active_state_class = ""
            self.last_size = (0, 0)
            self.last_tools: list[str] = []

            # Transparent outer box leaves room for the soft drop shadow.
            outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
            outer.get_style_context().add_class("hud-root")
            outer.set_border_width(14)
            self.add(outer)

            self.shell = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
            self.shell.get_style_context().add_class("hud-shell")
            self.shell.set_size_request(CARD_W, -1)
            outer.pack_start(self.shell, True, True, 0)

            glow = Gtk.Box()
            glow.get_style_context().add_class("glow-line")
            self.shell.pack_start(glow, False, False, 0)

            # ── Header: orb · name/state · tone · equalizer · actions
            hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=11)
            self.shell.pack_start(hdr, False, False, 0)

            self.orb_frame = Gtk.Box()
            self.orb_frame.get_style_context().add_class("orb-frame")
            self.orb_frame.set_valign(Gtk.Align.CENTER)
            pix = _round_orb(40)
            if pix is not None:
                self.orb_frame.pack_start(Gtk.Image.new_from_pixbuf(pix), False, False, 0)
            hdr.pack_start(self.orb_frame, False, False, 0)

            titles = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=1)
            titles.set_valign(Gtk.Align.CENTER)
            hdr.pack_start(titles, False, False, 0)
            self.name_lbl = Gtk.Label(label="Cyrus", xalign=0.0)
            self.name_lbl.get_style_context().add_class("hud-name")
            titles.pack_start(self.name_lbl, False, False, 0)
            state_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=5)
            titles.pack_start(state_row, False, False, 0)
            dot = Gtk.Label(label="●")
            dot.get_style_context().add_class("state-dot")
            state_row.pack_start(dot, False, False, 0)
            self.state_lbl = Gtk.Label(label="Listening", xalign=0.0)
            self.state_lbl.get_style_context().add_class("hud-state")
            state_row.pack_start(self.state_lbl, False, False, 0)
            self.provider_lbl = Gtk.Label(label="", xalign=0.0)
            self.provider_lbl.get_style_context().add_class("hud-provider")
            state_row.pack_start(self.provider_lbl, False, False, 0)

            hdr.pack_start(Gtk.Box(hexpand=True), True, True, 0)

            self.tone_lbl = Gtk.Label(label="CALM")
            self.tone_lbl.get_style_context().add_class("hud-tone")
            self.tone_lbl.set_valign(Gtk.Align.CENTER)
            hdr.pack_start(self.tone_lbl, False, False, 0)

            eq = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=3)
            eq.set_size_request(-1, 20)
            eq.set_valign(Gtk.Align.CENTER)
            self.bars: list[Gtk.Box] = []
            for _ in range(N_BARS):
                bar = Gtk.Box()
                bar.get_style_context().add_class("eq-bar")
                bar.set_valign(Gtk.Align.CENTER)
                bar.set_size_request(3, 6)
                eq.pack_start(bar, False, False, 0)
                self.bars.append(bar)
            hdr.pack_start(eq, False, False, 2)

            btn_open = _icon_button("view-grid-symbolic", "Open Cyrus", "hud-icon-btn")
            btn_open.connect("clicked", self._on_open_app)
            hdr.pack_start(btn_open, False, False, 0)
            btn_close = _icon_button("window-close-symbolic", "Hide", "hud-icon-btn")
            btn_close.connect("clicked", self._on_hide_clicked)
            hdr.pack_start(btn_close, False, False, 0)

            # ── Body: you-bubble, reply, tool chips
            body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
            body.set_margin_top(14)
            self.shell.pack_start(body, False, False, 0)

            self.user_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL)
            self.user_lbl = Gtk.Label(label="", xalign=0.0)
            self.user_lbl.get_style_context().add_class("user-bubble")
            self.user_lbl.set_line_wrap(True)
            self.user_lbl.set_max_width_chars(38)
            self.user_row.pack_end(self.user_lbl, False, False, 0)
            body.pack_start(self.user_row, False, False, 0)

            self.scroller = Gtk.ScrolledWindow()
            self.scroller.get_style_context().add_class("hud-scroll")
            self.scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
            self.scroller.set_propagate_natural_height(True)
            self.scroller.set_max_content_height(190)
            self.scroller.set_shadow_type(Gtk.ShadowType.NONE)
            body.pack_start(self.scroller, False, False, 0)
            self.reply_lbl = Gtk.Label(label="", xalign=0.0)
            self.reply_lbl.get_style_context().add_class("msg-bot")
            self.reply_lbl.set_line_wrap(True)
            self.reply_lbl.set_max_width_chars(46)
            self.reply_lbl.set_selectable(True)
            self.reply_lbl.set_can_focus(False)
            self.reply_lbl.set_valign(Gtk.Align.START)
            self.scroller.add(self.reply_lbl)

            self.tools_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
            body.pack_start(self.tools_row, False, False, 0)

            # ── Footer: follow-up timer + reply pill
            self.followup_bar = Gtk.ProgressBar()
            self.followup_bar.get_style_context().add_class("followup")
            self.followup_bar.set_margin_top(12)
            self.shell.pack_start(self.followup_bar, False, False, 0)

            pill = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
            pill.get_style_context().add_class("input-pill")
            pill.set_margin_top(12)
            self.shell.pack_start(pill, False, False, 0)

            self.entry = Gtk.Entry()
            self.entry.set_placeholder_text("Reply to Cyrus…")
            self.entry.set_has_frame(False)
            self.entry.get_style_context().add_class("hud-entry")
            self.entry.connect("activate", self._on_send_text)
            self.entry.connect("button-press-event", self._on_entry_pressed)
            pill.pack_start(self.entry, True, True, 0)

            btn_send = _icon_button("go-up-symbolic", "Send", "hud-send")
            btn_send.connect("clicked", self._on_send_text)
            pill.pack_start(btn_send, False, False, 0)

            self.connect("focus-out-event", self._on_focus_out)
            GLib.timeout_add(60, self._tick)

        # ── Focus handling: only take the keyboard when the user clicks the reply box
        def _on_entry_pressed(self, _w, _ev) -> bool:
            if not self.get_accept_focus():
                self.set_accept_focus(True)
                self.present()
                GLib.idle_add(self.entry.grab_focus)
            return False

        def _on_focus_out(self, _w, _ev) -> bool:
            if not self.entry.get_text():
                self.set_accept_focus(False)
            return False

        def _on_send_text(self, _widget) -> None:
            prompt = self.entry.get_text().strip()
            if not prompt:
                return
            self.entry.set_text("")
            self.set_accept_focus(False)
            name = str(self.cur_state.get("assistant_name", "Cyrus"))
            publish_hud_state(
                "thinking", assistant_name=name, user_text=prompt, reply_text="",
                mood="focused", audio_level=0.5, ttl_seconds=60.0,
            )

            def _worker() -> None:
                try:
                    res = _local_post("/api/local/ask", {"prompt": prompt}, timeout=90)
                    reply = str(res.get("reply") or res.get("error") or "Done.")
                    tools = [a.get("tool", "") for a in (res.get("tool_actions") or []) if a.get("tool")]
                    publish_hud_state(
                        "speaking", assistant_name=name, user_text=prompt, reply_text=reply,
                        tools=tools, provider=str(res.get("provider") or ""),
                        mood=str(res.get("mood") or "warm"), audio_level=0.8,
                        followup_until=time.time() + 20.0, ttl_seconds=25.0,
                    )
                    _local_post("/api/local/test-voice", {"text": reply}, timeout=60)
                except Exception as exc:
                    publish_hud_state(
                        "alert", assistant_name=name, user_text=prompt,
                        reply_text=f"I could not reach the assistant service: {exc}",
                        mood="alert", ttl_seconds=10.0,
                    )

            threading.Thread(target=_worker, daemon=True).start()

        def _on_open_app(self, _btn) -> None:
            url = f"{LOCAL_API}/"
            flatpak_chrome = Path.home() / ".local/share/flatpak/exports/bin/com.google.Chrome"
            if flatpak_chrome.is_file():
                cmd = [str(flatpak_chrome), url]
            elif shutil.which("google-chrome"):
                cmd = ["google-chrome", url]
            elif shutil.which("flatpak"):
                cmd = ["flatpak", "run", "com.google.Chrome", url]
            else:
                cmd = ["xdg-open", url]
            subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True,
            )

        def _on_hide_clicked(self, _btn) -> None:
            self.manually_hidden_ts = float(self.cur_state.get("ts", time.time()))
            self._hide_now()

        def _hide_now(self) -> None:
            self.hide()
            self.visible_now = False
            self.opacity_now = 0.0
            self.set_accept_focus(False)

        # ── Placement: bottom-right of the work area (X11 path; layer-shell anchors itself)
        def _position_window(self) -> None:
            if layer_shell is not None:
                return
            display = Gdk.Display.get_default()
            mon = display.get_primary_monitor() or display.get_monitor(0) if display else None
            if not mon:
                return
            wa = mon.get_workarea()
            self.move(wa.x + wa.width - MARGIN, wa.y + wa.height - MARGIN)

        def _set_state_class(self, st: str) -> None:
            cls = f"state-{st if st in STATE_STYLE else 'speaking'}"
            if cls == self.active_state_class:
                return
            ctx = self.shell.get_style_context()
            if self.active_state_class:
                ctx.remove_class(self.active_state_class)
            ctx.add_class(cls)
            self.active_state_class = cls

        def _poll_state(self) -> None:
            if not HUD_STATE_PATH.is_file():
                return
            try:
                mtime = HUD_STATE_PATH.stat().st_mtime
                if mtime != self.last_mtime:
                    self.last_mtime = mtime
                    data = json.loads(HUD_STATE_PATH.read_text(encoding="utf-8"))
                    if isinstance(data, dict):
                        self.cur_state = data
            except Exception:
                pass

        def _set_tools(self, tools: list[str]) -> None:
            if tools == self.last_tools:
                return
            self.last_tools = list(tools)
            for child in self.tools_row.get_children():
                self.tools_row.remove(child)
            for t in tools[:3]:
                chip = Gtk.Label(label=f"● {str(t).replace('_', ' ')}")
                ctx = chip.get_style_context()
                ctx.add_class("meta-chip")
                ctx.add_class("ok")
                self.tools_row.pack_start(chip, False, False, 0)
            self.tools_row.set_visible(bool(tools))
            self.tools_row.show_all() if tools else None

        def _tick(self) -> bool:
            self._poll_state()
            now = time.time()
            st = str(self.cur_state.get("state", "idle"))
            ts = float(self.cur_state.get("ts", 0.0))
            exp = float(self.cur_state.get("expires_at", 0.0))
            followup_until = float(self.cur_state.get("followup_until", 0.0))

            typing = self.entry.has_focus() and bool(self.entry.get_text())
            active = (
                st != "idle"
                and ts > self.manually_hidden_ts
                and (typing or now < exp or now < followup_until)
            )
            if not active:
                if self.visible_now:
                    self.opacity_now = max(0.0, self.opacity_now - 0.12)
                    self.set_opacity(self.opacity_now)
                    if self.opacity_now <= 0.0:
                        self._hide_now()
                return True

            if not self.visible_now:
                self.opacity_now = 0.0
                self.set_opacity(0.0)
                self.show_all()
                self._position_window()
                self.visible_now = True
            if self.opacity_now < 1.0:
                self.opacity_now = min(1.0, self.opacity_now + 0.16)
                self.set_opacity(self.opacity_now)

            size = self.get_size()
            if size != self.last_size:
                self.last_size = size
                self._position_window()

            self._set_state_class(st)
            self.phase += 0.35

            name = str(self.cur_state.get("assistant_name", "Cyrus"))
            provider = str(self.cur_state.get("provider", ""))
            mood = str(self.cur_state.get("mood", "warm")).lower()
            user_text = str(self.cur_state.get("user_text", ""))
            reply_text = str(self.cur_state.get("reply_text", ""))
            subtitle = str(self.cur_state.get("subtitle", ""))
            tools = [str(t) for t in (self.cur_state.get("tools") or []) if t]
            audio = float(self.cur_state.get("audio_level", 0.5))

            self.name_lbl.set_text(name)
            label = STATE_STYLE.get(st, ("", st.title()))[1]
            if st == "followup" and followup_until > now:
                rem = int(math.ceil(followup_until - now))
                label = f"{label} · {rem}s"
                self.followup_bar.set_fraction(max(0.0, min(1.0, (followup_until - now) / 20.0)))
                self.followup_bar.show()
            else:
                self.followup_bar.hide()
            self.state_lbl.set_text(label)
            self.provider_lbl.set_text(f"· {provider.title()}" if provider else "")
            self.provider_lbl.set_visible(bool(provider))
            self.tone_lbl.set_text(MOOD_LABELS.get(mood, "Calm").upper())

            # Live equalizer: livelier while listening / speaking.
            energy = 1.0 if st in ("speaking", "listening", "wake") else 0.55 if st == "thinking" else 0.3
            for i, bar in enumerate(self.bars):
                amp = abs(math.sin(self.phase + i * 0.9)) * 0.6 + abs(math.sin(self.phase * 0.53 + i * 1.7)) * 0.4
                h = 4 + int(14 * amp * max(0.25, audio) * energy)
                bar.set_size_request(3, h)

            if user_text:
                self.user_lbl.set_text(user_text)
                self.user_row.show()
            else:
                self.user_row.hide()

            if reply_text:
                self.reply_lbl.get_style_context().remove_class("msg-caption")
                self.reply_lbl.set_text(reply_text)
            else:
                self.reply_lbl.get_style_context().add_class("msg-caption")
                self.reply_lbl.set_text(subtitle or IDLE_CAPTIONS.get(st, ""))
            self.scroller.set_visible(bool(self.reply_lbl.get_text()))

            self._set_tools(tools)
            self.tools_row.set_visible(bool(self.last_tools))
            return True

    if demo:
        GLib.timeout_add(
            300,
            lambda: (
                publish_hud_state(
                    state="speaking",
                    assistant_name="Cyrus",
                    user_text="What can you do on my laptop?",
                    reply_text="I can check your CPU, memory and battery, control volume and media, open apps, find files and switch your default browser. Just talk or type below whenever you need a hand.",
                    tools=["get_system_status"],
                    provider="claude",
                    mood="warm",
                    audio_level=0.8,
                    followup_until=time.time() + 14.0,
                    ttl_seconds=14.0,
                ),
                False,
            )[1],
        )

    class CyrusDockPill(Gtk.Window):
        """Always-visible mini floating Cyrus button on the right edge to pop open the HUD anytime."""

        def __init__(self, hud_win: CyrusHudWindow) -> None:
            super().__init__(type=Gtk.WindowType.TOPLEVEL)
            self._hud = hud_win
            self.set_title("Cyrus Launcher")
            self.set_decorated(False)
            self.set_resizable(False)
            self.set_skip_taskbar_hint(True)
            self.set_skip_pager_hint(True)
            self.set_accept_focus(False)
            self.set_keep_above(True)
            self.set_app_paintable(True)
            screen = self.get_screen()
            visual = screen.get_rgba_visual() if screen else None
            if visual:
                self.set_visual(visual)

            if _HAS_LAYER_SHELL and GtkLayerShell is not None:
                GtkLayerShell.init_for_window(self)
                GtkLayerShell.set_namespace(self, "cyrus-dock-pill")
                GtkLayerShell.set_layer(self, GtkLayerShell.Layer.TOP)
                GtkLayerShell.set_keyboard_mode(self, GtkLayerShell.KeyboardMode.NONE)
                GtkLayerShell.set_anchor(self, GtkLayerShell.Edge.RIGHT, True)
                GtkLayerShell.set_anchor(self, GtkLayerShell.Edge.BOTTOM, True)
                GtkLayerShell.set_margin(self, GtkLayerShell.Edge.RIGHT, 14)
                GtkLayerShell.set_margin(self, GtkLayerShell.Edge.BOTTOM, 84)

            btn = Gtk.Button(label="C")
            btn.set_tooltip_text("Click to open Cyrus HUD")
            btn.set_size_request(42, 42)
            btn.get_style_context().add_class("hud-send")
            btn.connect("clicked", self._on_open_hud)
            self.add(btn)
            self.show_all()

        def _on_open_hud(self, _btn) -> None:
            self._hud.manually_hidden_ts = 0.0
            publish_hud_state(
                state="wake",
                assistant_name="Cyrus",
                subtitle="Ready — speak or type your command below",
                mood="warm",
                audio_level=0.5,
                ttl_seconds=30.0,
            )

    hud = CyrusHudWindow()
    CyrusDockPill(hud)
    Gtk.main()
