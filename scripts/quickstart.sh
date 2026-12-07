#!/usr/bin/env bash
set -euo pipefail

# Cyrus Link 1-Line Linux Quickstart Installer
# Usage: curl -fsSL https://raw.githubusercontent.com/MANISHUKIRADE/cyrus-link/main/scripts/quickstart.sh | bash

INSTALL_DIR="${CYRUS_INSTALL_DIR:-${HOME}/cyrus-link}"
REPO_URL="https://github.com/MANISHUKIRADE/cyrus-link.git"

echo "==> Installing Cyrus Link into ${INSTALL_DIR}..."
if ! command -v git >/dev/null 2>&1; then
  echo "Error: git is required. Install with: sudo apt install -y git"
  exit 1
fi

if [ -d "${INSTALL_DIR}/.git" ]; then
  echo "==> Existing installation found, pulling latest main..."
  git -C "${INSTALL_DIR}" pull --ff-only
else
  git clone --depth 1 "${REPO_URL}" "${INSTALL_DIR}"
fi

bash "${INSTALL_DIR}/scripts/install-linux.sh"
echo ""
echo "==> Cyrus Link installed! Open http://127.0.0.1:8764/ after starting the services."
