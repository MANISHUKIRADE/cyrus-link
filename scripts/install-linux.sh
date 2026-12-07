#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
CFG_DIR="${HOME}/.config/pixel-gemini-bridge"
BIN_DIR="${HOME}/.local/bin"
SYSTEMD_DIR="${HOME}/.config/systemd/user"

mkdir -p "${CFG_DIR}" "${BIN_DIR}" "${SYSTEMD_DIR}"
chmod 700 "${CFG_DIR}"

# 1. Create protected env file for GEMINI_API_KEY and optional relay URL
ENV_FILE="${CFG_DIR}/env"
if [[ ! -f "${ENV_FILE}" ]]; then
  cat > "${ENV_FILE}" <<'EOF'
# Pixel Gemini Bridge configuration (chmod 600)
# Set one or BOTH API keys below for dual Gemini + Claude support:
GEMINI_API_KEY=
GEMINI_MODEL=gemini-2.5-flash

ANTHROPIC_API_KEY=
CLAUDE_MODEL=claude-sonnet-4-6

# Default provider: auto | gemini | claude (you can also switch live on Pixel 11)
AI_PROVIDER=auto

# Optional: wss://your-relay.example.com/ws for anywhere-over-internet access
PGB_RELAY_URL=
EOF
  chmod 600 "${ENV_FILE}"
  echo "[OK] Created ${ENV_FILE} (edit it to add your GEMINI_API_KEY)"
else
  echo "[OK] Keeping existing ${ENV_FILE}"
fi

# 2. Generate local HTTPS/WSS TLS certificate (for Pixel 11 Chrome WebCrypto Secure Context)
PYTHONPATH="${REPO_ROOT}/laptop-daemon" python3 -m laptop_daemon --config-dir "${CFG_DIR}" init-tls

# 3. Install convenient CLI wrapper (~/.local/bin/gemini-laptop)
cat > "${BIN_DIR}/gemini-laptop" <<EOF
#!/usr/bin/env bash
export PYTHONPATH="${REPO_ROOT}/laptop-daemon\${PYTHONPATH:+:\$PYTHONPATH}"
exec python3 -m laptop_daemon --config-dir "${CFG_DIR}" "\$@"
EOF
chmod +x "${BIN_DIR}/gemini-laptop"
echo "[OK] Installed CLI launcher at ${BIN_DIR}/gemini-laptop"

# 4. Install systemd --user background service (auto-start on Linux login)
SERVICE_FILE="${SYSTEMD_DIR}/pixel-gemini-bridge.service"
cat > "${SERVICE_FILE}" <<EOF
[Unit]
Description=Pixel Gemini Bridge E2EE Laptop Assistant Daemon
After=network-online.target pipewire.service pipewire-pulse.service wireplumber.service graphical-session.target
Wants=network-online.target pipewire.service pipewire-pulse.service wireplumber.service

[Service]
Type=simple
Environment=PATH=/usr/local/bin:/usr/bin:/bin:${HOME}/.pyenv/shims:${HOME}/.local/bin
Environment=PYTHONPATH=${REPO_ROOT}/laptop-daemon
ExecStart=/usr/bin/python3 -m laptop_daemon --config-dir ${CFG_DIR} serve --port 8765 --tls
Restart=on-failure
RestartSec=3

[Install]
WantedBy=default.target
EOF
echo "[OK] Installed systemd user unit at ${SERVICE_FILE}"

# 5. Install systemd --user voice listener service ("Hey Sirius" always-on offline wake word)
VOICE_SERVICE_FILE="${SYSTEMD_DIR}/sirius-voice.service"
cat > "${VOICE_SERVICE_FILE}" <<EOF
[Unit]
Description=Hey Sirius Offline Voice Assistant (PipeWire + Whisper + Claude/Gemini)
After=pipewire.service pipewire-pulse.service wireplumber.service graphical-session.target pixel-gemini-bridge.service
Wants=pipewire.service pipewire-pulse.service wireplumber.service

[Service]
Type=simple
Environment=PATH=/usr/local/bin:/usr/bin:/bin:${HOME}/.pyenv/shims:${HOME}/.local/bin
Environment=PYTHONPATH=${REPO_ROOT}/laptop-daemon
ExecStart=/usr/bin/python3 -m laptop_daemon --config-dir ${CFG_DIR} listen
Restart=on-failure
RestartSec=4

[Install]
WantedBy=default.target
EOF
echo "[OK] Installed systemd user unit at ${VOICE_SERVICE_FILE}"

# 6. Install systemd --user floating High-Tech HUD Overlay service
# The overlay uses gtk-layer-shell to sit bottom-right above all apps on Wayland.
# If it is not installed system-wide, extract the tiny distro packages into the
# user's home (no root needed). hud_overlay.py picks it up automatically.
LS_DIR="${HOME}/.local/share/cyrus/layershell"
if ! python3 -c "import gi; gi.require_version('GtkLayerShell','0.1')" 2>/dev/null \
   && [ ! -f "${LS_DIR}/usr/lib/x86_64-linux-gnu/libgtk-layer-shell.so.0" ] \
   && command -v apt-get >/dev/null 2>&1; then
  LS_TMP="$(mktemp -d)"
  if (cd "${LS_TMP}" && apt-get download gir1.2-gtklayershell-0.1 libgtk-layer-shell0 >/dev/null 2>&1); then
    mkdir -p "${LS_DIR}"
    for deb in "${LS_TMP}"/*.deb; do dpkg -x "${deb}" "${LS_DIR}"; done
    echo "[OK] Installed gtk-layer-shell for the overlay in ${LS_DIR}"
  else
    echo "[WARN] Could not download gtk-layer-shell; overlay will use a normal window."
  fi
  rm -rf "${LS_TMP}"
fi
HUD_SERVICE_FILE="${SYSTEMD_DIR}/cyrus-hud.service"
cat > "${HUD_SERVICE_FILE}" <<EOF
[Unit]
Description=Cyrus High-Tech Floating Desktop HUD Overlay
After=graphical-session.target sirius-voice.service
PartOf=graphical-session.target

[Service]
Type=simple
Environment=PYTHONPATH=${REPO_ROOT}/laptop-daemon
ExecStart=/usr/bin/python3 -m laptop_daemon --config-dir ${CFG_DIR} hud
Restart=on-failure
RestartSec=3

[Install]
WantedBy=graphical-session.target default.target
EOF
echo "[OK] Installed systemd user unit at ${HUD_SERVICE_FILE}"

echo ""
echo "Next steps:"
echo "  1) Edit ${ENV_FILE} and add GEMINI_API_KEY / ANTHROPIC_API_KEY (or use 'ant auth login')"
echo "  2) Start & enable auto-start on login:"
echo "       systemctl --user daemon-reload"
echo "       systemctl --user enable --now pixel-gemini-bridge.service sirius-voice.service"
echo "  3) Generate a Pixel 11 pairing code anytime:"
echo "       gemini-laptop pair --tls"
echo "  4) Chat with Sirius right from your laptop terminal (or bind 'gemini-laptop listen --once' to Super+Space):"
echo "       gemini-laptop chat"
