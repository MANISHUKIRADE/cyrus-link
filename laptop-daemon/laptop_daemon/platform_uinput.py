"""
Native Linux /dev/uinput virtual mouse & keyboard adapter (Wayland & X11).

Creates two dedicated kernel input devices ("Cyrus Link Virtual Mouse" and
"Cyrus Link Virtual Keyboard") so libinput / COSMIC / GNOME / Sway / X11
attach both pointer and keyboard capabilities cleanly without requiring
`sudo`, `ydotoold`, or external binaries.
"""

from __future__ import annotations

import os
import re
import struct
import threading
import time

try:
    import fcntl  # type: ignore
except ImportError:  # pragma: no cover
    fcntl = None

# Linux struct input_event uses `struct timeval` (two C longs) + __u16 type + __u16 code + __s32 value.
_EVENT_FMT = "llHHi"


class UInputVirtualDevice:
    """Zero-dependency native Linux /dev/uinput virtual mouse + keyboard."""

    UI_DEV_CREATE = 0x5501
    UI_DEV_DESTROY = 0x5502
    UI_DEV_SETUP = 0x405C5503
    UI_SET_EVBIT = 0x40045564
    UI_SET_KEYBIT = 0x40045565
    UI_SET_RELBIT = 0x40045566

    EV_SYN = 0x00
    EV_KEY = 0x01
    EV_REL = 0x02

    REL_X = 0x00
    REL_Y = 0x01
    REL_WHEEL = 0x08

    BTN_LEFT = 0x110
    BTN_RIGHT = 0x111
    BTN_MIDDLE = 0x112

    KEY_LEFTSHIFT = 42
    KEY_LEFTCTRL = 29
    KEY_LEFTALT = 56
    KEY_LEFTMETA = 125

    # US-QWERTY ASCII -> (evdev keycode, shift_required)
    _CHAR_MAP: dict[str, tuple[int, bool]] = {
        "1": (2, False), "!": (2, True),
        "2": (3, False), "@": (3, True),
        "3": (4, False), "#": (4, True),
        "4": (5, False), "$": (5, True),
        "5": (6, False), "%": (6, True),
        "6": (7, False), "^": (7, True),
        "7": (8, False), "&": (8, True),
        "8": (9, False), "*": (9, True),
        "9": (10, False), "(": (10, True),
        "0": (11, False), ")": (11, True),
        "-": (12, False), "_": (12, True),
        "=": (13, False), "+": (13, True),
        "\t": (15, False),
        "q": (16, False), "Q": (16, True),
        "w": (17, False), "W": (17, True),
        "e": (18, False), "E": (18, True),
        "r": (19, False), "R": (19, True),
        "t": (20, False), "T": (20, True),
        "y": (21, False), "Y": (21, True),
        "u": (22, False), "U": (22, True),
        "i": (23, False), "I": (23, True),
        "o": (24, False), "O": (24, True),
        "p": (25, False), "P": (25, True),
        "[": (26, False), "{": (26, True),
        "]": (27, False), "}": (27, True),
        "\n": (28, False), "\r": (28, False),
        "a": (30, False), "A": (30, True),
        "s": (31, False), "S": (31, True),
        "d": (32, False), "D": (32, True),
        "f": (33, False), "F": (33, True),
        "g": (34, False), "G": (34, True),
        "h": (35, False), "H": (35, True),
        "j": (36, False), "J": (36, True),
        "k": (37, False), "K": (37, True),
        "l": (38, False), "L": (38, True),
        ";": (39, False), ":": (39, True),
        "'": (40, False), '"': (40, True),
        "`": (41, False), "~": (41, True),
        "\\": (43, False), "|": (43, True),
        "z": (44, False), "Z": (44, True),
        "x": (45, False), "X": (45, True),
        "c": (46, False), "C": (46, True),
        "v": (47, False), "V": (47, True),
        "b": (48, False), "B": (48, True),
        "n": (49, False), "N": (49, True),
        "m": (50, False), "M": (50, True),
        ",": (51, False), "<": (51, True),
        ".": (52, False), ">": (52, True),
        "/": (53, False), "?": (53, True),
        " ": (57, False),
    }

    _KEY_NAMES: dict[str, int] = {
        "esc": 1, "escape": 1, "backspace": 14, "tab": 15, "enter": 28, "return": 28,
        "ctrl": 29, "control": 29, "shift": 42, "alt": 56, "space": 57,
        "super": 125, "meta": 125, "win": 125,
        "up": 103, "left": 105, "right": 106, "down": 108,
        "home": 102, "end": 107, "pageup": 104, "pagedown": 109, "delete": 111,
        "f1": 59, "f2": 60, "f3": 61, "f4": 62, "f5": 63, "f6": 64,
        "f7": 65, "f8": 66, "f9": 67, "f10": 68, "f11": 87, "f12": 88,
    }

    def __init__(self, precreate: bool = True) -> None:
        self._mouse_fd: int | None = None
        self._kbd_fd: int | None = None
        self._lock = threading.Lock()
        # Pre-create virtual devices at startup so udev/libinput/Wayland attach them immediately
        if precreate and self.is_available():
            try:
                self._ensure_mouse()
                self._ensure_kbd()
            except OSError:
                pass

    @staticmethod
    def is_available() -> bool:
        return fcntl is not None and os.path.exists("/dev/uinput") and os.access("/dev/uinput", os.W_OK)

    def _ensure_mouse(self) -> int:
        if self._mouse_fd is not None:
            return self._mouse_fd
        if fcntl is None:
            raise OSError("uinput unavailable on this platform")
        fd = os.open("/dev/uinput", os.O_WRONLY | os.O_NONBLOCK)
        try:
            for ev in (self.EV_SYN, self.EV_KEY, self.EV_REL):
                fcntl.ioctl(fd, self.UI_SET_EVBIT, ev)
            for rel in (self.REL_X, self.REL_Y, self.REL_WHEEL):
                fcntl.ioctl(fd, self.UI_SET_RELBIT, rel)
            for btn in (self.BTN_LEFT, self.BTN_RIGHT, self.BTN_MIDDLE):
                fcntl.ioctl(fd, self.UI_SET_KEYBIT, btn)
            setup = struct.pack("HHHH80sI", 0x03, 0x1234, 0x5678, 1, b"Cyrus Link Virtual Mouse", 0)
            fcntl.ioctl(fd, self.UI_DEV_SETUP, setup)
            fcntl.ioctl(fd, self.UI_DEV_CREATE)
            time.sleep(0.25)
            self._mouse_fd = fd
            return fd
        except Exception:
            os.close(fd)
            raise

    def _ensure_kbd(self) -> int:
        if self._kbd_fd is not None:
            return self._kbd_fd
        if fcntl is None:
            raise OSError("uinput unavailable on this platform")
        fd = os.open("/dev/uinput", os.O_WRONLY | os.O_NONBLOCK)
        try:
            for ev in (self.EV_SYN, self.EV_KEY):
                fcntl.ioctl(fd, self.UI_SET_EVBIT, ev)
            for keycode in range(1, 126):
                fcntl.ioctl(fd, self.UI_SET_KEYBIT, keycode)
            setup = struct.pack("HHHH80sI", 0x03, 0x1234, 0x5679, 1, b"Cyrus Link Virtual Keyboard", 0)
            fcntl.ioctl(fd, self.UI_DEV_SETUP, setup)
            fcntl.ioctl(fd, self.UI_DEV_CREATE)
            time.sleep(0.25)
            self._kbd_fd = fd
            return fd
        except Exception:
            os.close(fd)
            raise

    def _emit(self, fd: int, ev_type: int, code: int, value: int) -> None:
        os.write(fd, struct.pack(_EVENT_FMT, 0, 0, ev_type, code, value))

    def _syn(self, fd: int) -> None:
        self._emit(fd, self.EV_SYN, 0, 0)

    def mouse_move(self, dx: int, dy: int) -> None:
        with self._lock:
            fd = self._ensure_mouse()
            if dx:
                self._emit(fd, self.EV_REL, self.REL_X, dx)
            if dy:
                self._emit(fd, self.EV_REL, self.REL_Y, dy)
            self._syn(fd)

    def mouse_click(self, button: str = "left", double: bool = False) -> None:
        btn_map = {"left": self.BTN_LEFT, "right": self.BTN_RIGHT, "middle": self.BTN_MIDDLE}
        code = btn_map[button]
        with self._lock:
            fd = self._ensure_mouse()
            for idx in range(2 if double else 1):
                self._emit(fd, self.EV_KEY, code, 1)
                self._syn(fd)
                time.sleep(0.015)
                self._emit(fd, self.EV_KEY, code, 0)
                self._syn(fd)
                if double and idx == 0:
                    time.sleep(0.05)

    def mouse_scroll(self, dy: int) -> None:
        if dy == 0:
            return
        with self._lock:
            fd = self._ensure_mouse()
            self._emit(fd, self.EV_REL, self.REL_WHEEL, dy)
            self._syn(fd)

    def type_text(self, text: str) -> None:
        with self._lock:
            fd = self._ensure_kbd()
            for ch in text:
                mapping = self._CHAR_MAP.get(ch)
                if not mapping:
                    continue
                code, shift = mapping
                if shift:
                    self._emit(fd, self.EV_KEY, self.KEY_LEFTSHIFT, 1)
                    self._syn(fd)
                    time.sleep(0.005)
                self._emit(fd, self.EV_KEY, code, 1)
                self._syn(fd)
                time.sleep(0.005)
                self._emit(fd, self.EV_KEY, code, 0)
                self._syn(fd)
                if shift:
                    time.sleep(0.005)
                    self._emit(fd, self.EV_KEY, self.KEY_LEFTSHIFT, 0)
                    self._syn(fd)
                time.sleep(0.008)

    def key_combo(self, combo: str) -> bool:
        parts = [p.strip().lower() for p in re.split(r"[+ ]+", combo) if p.strip()]
        codes: list[int] = []
        for p in parts:
            if p in self._KEY_NAMES:
                codes.append(self._KEY_NAMES[p])
            elif len(p) == 1 and p in self._CHAR_MAP:
                codes.append(self._CHAR_MAP[p][0])
            else:
                return False
        if not codes:
            return False
        with self._lock:
            fd = self._ensure_kbd()
            for c in codes:
                self._emit(fd, self.EV_KEY, c, 1)
                self._syn(fd)
            time.sleep(0.015)
            for c in reversed(codes):
                self._emit(fd, self.EV_KEY, c, 0)
                self._syn(fd)
        return True

    def close(self) -> None:
        with self._lock:
            for attr in ("_mouse_fd", "_kbd_fd"):
                fd = getattr(self, attr)
                if fd is not None:
                    try:
                        if fcntl is not None:
                            fcntl.ioctl(fd, self.UI_DEV_DESTROY)
                    except OSError:
                        pass
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                    setattr(self, attr, None)
