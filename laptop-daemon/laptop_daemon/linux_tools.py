"""
Comprehensive Linux Desktop & System Administration Toolkit for Cyrus Link (Pop!_OS / Ubuntu / Wayland & X11).

All outputs are structured JSON and automatically scrubbed with `redact_secrets()`.
Tools included:
- Network & Wi-Fi (`network_status`, `wifi_control`) via `nmcli` / `ip`
- Bluetooth (`bluetooth_control`) via `bluetoothctl`
- Audio sink/source switching (`audio_devices`) via `pactl`
- Window focus & graceful app closing (`window_control`)
- Journald logs (`journal_logs`) via `journalctl`
- Package & update inspection (`package_info`) via `apt` / `flatpak`
- Hardware, displays, USB, disks & inodes (`hardware_and_storage`)
- Power profiles (`power_profile`) via `system76-power` / `powerprofilesctl`
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from typing import Any

from .devops import redact_secrets

try:
    import psutil
except Exception:  # pragma: no cover
    psutil = None


class LinuxToolsController:
    """Safe, structured Linux desktop & sysadmin tools."""

    @staticmethod
    def _run(args: list[str], timeout: float = 8.0) -> tuple[int, str, str]:
        try:
            proc = subprocess.run(
                args,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            return proc.returncode, redact_secrets(proc.stdout), redact_secrets(proc.stderr)
        except FileNotFoundError:
            return 127, "", f"Not installed: {args[0]}"
        except subprocess.TimeoutExpired:
            return 124, "", f"Timed out after {timeout:.0f}s"
        except Exception as exc:
            return 1, "", str(exc)

    # --- 1. Network, Wi-Fi & VPN ---
    def network_status(self) -> dict[str, Any]:
        info: dict[str, Any] = {"ok": True, "interfaces": [], "wifi": {}, "vpn_active": []}
        if shutil.which("nmcli"):
            rc, out, _ = self._run(["nmcli", "-t", "-f", "DEVICE,TYPE,STATE,CONNECTION", "device"], timeout=4.0)
            if rc == 0:
                for line in out.splitlines():
                    parts = line.split(":")
                    if len(parts) >= 4:
                        dev, dtype, state, conn = parts[0], parts[1], parts[2], ":".join(parts[3:])
                        if dtype in ("wifi", "ethernet", "tun", "wireguard", "vpn"):
                            info["interfaces"].append(
                                {"device": dev, "type": dtype, "state": state, "connection": conn}
                            )
                        if dtype in ("tun", "wireguard", "vpn") and "connected" in state:
                            info["vpn_active"].append(conn or dev)
            rc2, wout, _ = self._run(["nmcli", "-t", "-f", "ACTIVE,SSID,SIGNAL,SECURITY", "dev", "wifi"], timeout=5.0)
            if rc2 == 0:
                for line in wout.splitlines():
                    if line.startswith("yes:"):
                        parts = line.split(":")
                        if len(parts) >= 4:
                            info["wifi"] = {
                                "connected": True,
                                "ssid": parts[1],
                                "signal": int(parts[2]) if parts[2].isdigit() else parts[2],
                                "security": parts[3],
                            }
                            break
        if shutil.which("ip"):
            rc3, ip_out, _ = self._run(["ip", "-4", "-o", "addr", "show", "scope", "global"], timeout=3.0)
            if rc3 == 0:
                ips = []
                for line in ip_out.splitlines():
                    m = re.search(r"^\d+:\s+(\S+)\s+inet\s+([0-9.]+/\d+)", line)
                    if m:
                        ips.append({"interface": m.group(1), "ipv4": m.group(2)})
                info["ipv4_addresses"] = ips
        return info

    def wifi_control(self, action: str = "list", ssid: str = "") -> dict[str, Any]:
        if not shutil.which("nmcli"):
            return {"ok": False, "error": "nmcli is not installed"}
        act = action.lower().strip()
        if act == "list":
            rc, out, err = self._run(
                ["nmcli", "-t", "-f", "ACTIVE,SSID,SIGNAL,SECURITY", "dev", "wifi", "list"], timeout=8.0
            )
            if rc != 0:
                return {"ok": False, "error": err.strip()[:300]}
            nets = []
            seen = set()
            for line in out.splitlines():
                parts = line.split(":")
                if len(parts) >= 4 and parts[1] and parts[1] not in seen:
                    seen.add(parts[1])
                    nets.append(
                        {
                            "active": parts[0] == "yes",
                            "ssid": parts[1],
                            "signal": int(parts[2]) if parts[2].isdigit() else 0,
                            "security": parts[3],
                        }
                    )
            nets.sort(key=lambda x: (not x["active"], -x["signal"]))
            return {"ok": True, "networks": nets[:15]}
        if act in ("on", "off"):
            rc, _, err = self._run(["nmcli", "radio", "wifi", act], timeout=5.0)
            return {"ok": rc == 0, "wifi_radio": act, "error": err.strip() or None}
        if act == "connect" and ssid.strip():
            rc, out, err = self._run(["nmcli", "con", "up", ssid.strip()], timeout=12.0)
            if rc != 0:
                rc, out, err = self._run(["nmcli", "dev", "wifi", "connect", ssid.strip()], timeout=12.0)
            return {"ok": rc == 0, "ssid": ssid.strip(), "output": (out or err).strip()[:300]}
        return {"ok": False, "error": "Supported actions: list, on, off, connect"}

    # --- 2. Bluetooth ---
    def bluetooth_control(self, action: str = "list", device: str = "") -> dict[str, Any]:
        if not shutil.which("bluetoothctl"):
            return {"ok": False, "error": "bluetoothctl is not installed"}
        act = action.lower().strip()
        if act == "list":
            rc, out, err = self._run(["bluetoothctl", "devices"], timeout=5.0)
            if rc != 0:
                return {"ok": False, "error": err.strip()[:300]}
            _, conn_out, _ = self._run(["bluetoothctl", "devices", "Connected"], timeout=5.0)
            conn_macs = set(re.findall(r"Device\s+([0-9A-Fa-f:]{17})", conn_out))
            devs = []
            for line in out.splitlines():
                m = re.match(r"Device\s+([0-9A-Fa-f:]{17})\s+(.+)", line.strip())
                if m:
                    devs.append({"mac": m.group(1), "name": m.group(2).strip(), "connected": m.group(1) in conn_macs})
            return {"ok": True, "devices": devs}
        if act in ("connect", "disconnect") and device.strip():
            target = device.strip()
            # Resolve friendly name to MAC if needed
            if not re.match(r"^[0-9A-Fa-f:]{17}$", target):
                listed = self.bluetooth_control("list")
                low = target.lower()
                match = next((d for d in listed.get("devices", []) if low in d["name"].lower()), None)
                if not match:
                    return {"ok": False, "error": f"Bluetooth device '{target}' not found in paired devices."}
                target = match["mac"]
            rc, out, err = self._run(["bluetoothctl", act, target], timeout=12.0)
            return {"ok": rc == 0, "action": act, "mac": target, "output": (out or err).strip()[:300]}
        if act in ("on", "off"):
            rc, out, err = self._run(["bluetoothctl", "power", act], timeout=5.0)
            return {"ok": rc == 0, "power": act, "output": (out or err).strip()[:200]}
        return {"ok": False, "error": "Supported actions: list, connect, disconnect, on, off"}

    # --- 3. Audio Sinks & Sources (Speakers / Headphones / Mics) ---
    def audio_devices(self, action: str = "list", device: str = "") -> dict[str, Any]:
        if not shutil.which("pactl"):
            return {"ok": False, "error": "pactl not installed"}
        act = action.lower().strip()
        if act == "list":
            _, def_sink, _ = self._run(["pactl", "get-default-sink"], timeout=3.0)
            _, def_src, _ = self._run(["pactl", "get-default-source"], timeout=3.0)
            _, sinks_out, _ = self._run(["pactl", "list", "short", "sinks"], timeout=3.0)
            _, srcs_out, _ = self._run(["pactl", "list", "short", "sources"], timeout=3.0)
            sinks = []
            for line in sinks_out.splitlines():
                p = line.split("\t")
                if len(p) >= 2:
                    sinks.append({"name": p[1], "state": p[-1], "default": p[1] == def_sink.strip()})
            sources = []
            for line in srcs_out.splitlines():
                p = line.split("\t")
                if len(p) >= 2 and ".monitor" not in p[1]:
                    sources.append({"name": p[1], "state": p[-1], "default": p[1] == def_src.strip()})
            return {"ok": True, "default_sink": def_sink.strip(), "default_source": def_src.strip(), "sinks": sinks, "sources": sources}
        if act in ("set_output", "set_sink") and device.strip():
            listed = self.audio_devices("list")
            low = device.strip().lower()
            match = next((s for s in listed.get("sinks", []) if low in s["name"].lower()), None)
            target = match["name"] if match else device.strip()
            rc, _, err = self._run(["pactl", "set-default-sink", target], timeout=4.0)
            return {"ok": rc == 0, "default_sink": target, "error": err.strip() or None}
        if act in ("set_input", "set_source", "set_mic") and device.strip():
            listed = self.audio_devices("list")
            low = device.strip().lower()
            match = next((s for s in listed.get("sources", []) if low in s["name"].lower()), None)
            target = match["name"] if match else device.strip()
            rc, _, err = self._run(["pactl", "set-default-source", target], timeout=4.0)
            return {"ok": rc == 0, "default_source": target, "error": err.strip() or None}
        return {"ok": False, "error": "Supported actions: list, set_output, set_input"}

    # --- 4. Window Focus & Graceful App Close ---
    def window_control(self, action: str, target: str) -> dict[str, Any]:
        act = action.lower().strip()
        tgt = target.strip()
        if not tgt:
            return {"ok": False, "error": "Target app or window name is required"}
        if act == "focus":
            if shutil.which("wmctrl"):
                rc, _, err = self._run(["wmctrl", "-a", tgt], timeout=3.0)
                if rc == 0:
                    return {"ok": True, "focused": tgt}
                return {"ok": False, "error": err.strip() or f"No X11/XWayland window matched '{tgt}'"}
            return {"ok": False, "error": "wmctrl not installed for window focus"}
        if act == "close":
            protected = {"systemd", "pipewire", "wireplumber", "cosmic-comp", "dbus-daemon", "sshd", "laptop_daemon"}
            low = tgt.lower()
            if any(p in low for p in protected):
                return {"ok": False, "error": f"Refusing to close protected system process '{tgt}'."}
            if psutil is None:
                return {"ok": False, "error": "psutil not available"}
            closed_pids: list[int] = []
            my_pid = os.getpid()
            for p in psutil.process_iter(["pid", "name", "cmdline"]):
                try:
                    pid = int(p.info["pid"])
                    if pid == my_pid:
                        continue
                    pname = (p.info.get("name") or "").lower()
                    cmd = " ".join(p.info.get("cmdline") or []).lower()
                    if any(pr in pname or pr in cmd for pr in protected):
                        continue
                    if low in pname or (len(low) >= 4 and low in cmd and "python" not in pname):
                        os.kill(pid, 15)  # SIGTERM (graceful)
                        closed_pids.append(pid)
                except Exception:
                    continue
            return {"ok": bool(closed_pids), "closed": tgt, "pids": closed_pids[:10]}
        return {"ok": False, "error": "Supported actions: focus, close"}

    # --- 5. Journalctl Logs ---
    def journal_logs(self, unit: str = "", lines: int = 40, user: bool = True, errors_only: bool = False) -> dict[str, Any]:
        if not shutil.which("journalctl"):
            return {"ok": False, "error": "journalctl not available"}
        n = max(5, min(200, int(lines)))
        cmd = ["journalctl", "--no-pager", "-n", str(n)]
        if user:
            cmd.append("--user")
        if unit.strip():
            clean_u = re.sub(r"[^A-Za-z0-9_@.\-]", "", unit.strip())
            cmd += ["-u", clean_u]
        if errors_only:
            cmd += ["-p", "err"]
        rc, out, err = self._run(cmd, timeout=6.0)
        if rc != 0:
            return {"ok": False, "error": (err or out).strip()[:400]}
        return {"ok": True, "unit": unit.strip() or "all", "lines": n, "logs": out[-6000:]}

    # --- 6. Packages & Updates (apt / flatpak) ---
    def package_info(self, action: str = "updates", query: str = "") -> dict[str, Any]:
        act = action.lower().strip()
        if act == "updates":
            apt_list: list[str] = []
            if shutil.which("apt"):
                rc, out, _ = self._run(["apt", "list", "--upgradable"], timeout=10.0)
                if rc == 0:
                    apt_list = [l.split("/")[0] for l in out.splitlines() if "/" in l and not l.startswith("Listing")]
            fp_list: list[str] = []
            if shutil.which("flatpak"):
                rc, out, _ = self._run(["flatpak", "remote-ls", "--updates", "--columns=application"], timeout=10.0)
                if rc == 0:
                    fp_list = [l.strip() for l in out.splitlines() if l.strip()]
            return {
                "ok": True,
                "apt_upgradable_count": len(apt_list),
                "apt_upgradable": apt_list[:20],
                "flatpak_updates_count": len(fp_list),
                "flatpak_updates": fp_list[:20],
            }
        if act == "installed" and query.strip():
            q = re.sub(r"[^A-Za-z0-9_.\-+]", "", query.strip()).lower()
            matches: list[str] = []
            if shutil.which("dpkg-query"):
                rc, out, _ = self._run(["dpkg-query", "-W", "-f=${Package}\t${Version}\n"], timeout=5.0)
                if rc == 0:
                    for line in out.splitlines():
                        if q in line.lower():
                            matches.append(line.replace("\t", " "))
            return {"ok": True, "query": q, "matches": matches[:25]}
        return {"ok": False, "error": "Supported actions: updates, installed"}

    # --- 7. Hardware, Storage, Inodes, USB & Displays ---
    def hardware_and_storage(self) -> dict[str, Any]:
        res: dict[str, Any] = {"ok": True}
        _, kern, _ = self._run(["uname", "-srm"], timeout=3.0)
        res["kernel"] = kern.strip()
        if shutil.which("uptime"):
            _, up, _ = self._run(["uptime", "-p"], timeout=3.0)
            res["uptime"] = up.strip()
        if shutil.which("lspci"):
            _, pci, _ = self._run(["lspci"], timeout=3.0)
            res["gpus"] = [l.strip() for l in pci.splitlines() if re.search(r"VGA|3D|Display", l, re.I)][:4]
        if shutil.which("df"):
            _, dfh, _ = self._run(["df", "-h", "--output=target,size,used,avail,pcent", "/"], timeout=3.0)
            _, dfi, _ = self._run(["df", "-i", "--output=target,ipcent", "/"], timeout=3.0)
            res["root_disk"] = dfh.strip()
            res["root_inodes"] = dfi.strip()
        if shutil.which("lsusb"):
            _, usb, _ = self._run(["lsusb"], timeout=3.0)
            res["usb_devices"] = [l.strip() for l in usb.splitlines() if "root hub" not in l.lower()][:12]
        return res

    # --- 8. Pop!_OS / Linux Power Profiles ---
    def power_profile(self, action: str = "get", profile: str = "") -> dict[str, Any]:
        act = action.lower().strip()
        if shutil.which("system76-power"):
            if act == "get":
                rc, out, err = self._run(["system76-power", "profile"], timeout=4.0)
                _, gfx, _ = self._run(["system76-power", "graphics"], timeout=4.0)
                return {
                    "ok": rc == 0,
                    "profile_info": (out or err).strip()[:400],
                    "graphics_mode": gfx.strip(),
                }
            if act == "set" and profile.lower().strip() in ("battery", "balanced", "performance"):
                prof = profile.lower().strip()
                rc, out, err = self._run(["system76-power", "profile", prof], timeout=5.0)
                return {"ok": rc == 0, "profile": prof, "output": (out or err).strip()[:300]}
        if shutil.which("powerprofilesctl"):
            if act == "get":
                rc, out, err = self._run(["powerprofilesctl", "get"], timeout=4.0)
                return {"ok": rc == 0, "profile": (out or err).strip()}
            if act == "set" and profile.lower().strip() in ("power-saver", "balanced", "performance"):
                rc, _, err = self._run(["powerprofilesctl", "set", profile.lower().strip()], timeout=5.0)
                return {"ok": rc == 0, "profile": profile.lower().strip(), "error": err.strip() or None}
        return {"ok": False, "error": "Neither system76-power nor powerprofilesctl is available"}
