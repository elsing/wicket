#!/usr/bin/env bash
# wicket-agent installer / updater
#
# Download and run directly (do NOT pipe — piping disables prompts):
#   curl -fsSL https://your-wicket-server/agent/install.sh -o install-agent.sh
#   sudo bash install-agent.sh
#
# Non-interactive (env vars override all prompts):
#   AGENT_TOKEN=xxx WICKET_SERVER=wss://... sudo bash install-agent.sh

set -euo pipefail

WICKET_PUBLIC_URL="__WICKET_PUBLIC_URL__"
INSTALL_DIR="/usr/local/bin"
SERVICE_NAME="wicket-agent"
KEY_FILE="/etc/wicket-agent.key"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"

info()    { echo "[wicket-agent] $*"; }
warning() { echo "[WARN] $*"; }
error()   { echo "[ERROR] $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || error "Please run as root: sudo bash $0"

# ── Detect existing installation ──────────────────────────────────────────────
BIN="${INSTALL_DIR}/wicket-agent"
bin_works() { [ -x "$1" ] && "$1" -generate-key >/dev/null 2>&1; }

ALREADY_INSTALLED=false
RECONFIGURE=false
if [ -f "${BIN}" ]; then
    ALREADY_INSTALLED=true
    warning "wicket-agent is already installed."
    if [ -z "${AGENT_TOKEN:-}" ]; then
        exec < /dev/tty
        read -rp "Update binary and keep existing config? [Y/n] (n = reconfigure): " CONFIRM
        [[ "${CONFIRM:-Y}" =~ ^[Nn] ]] && RECONFIGURE=true
    else
        RECONFIGURE=true  # token supplied via env => reconfigure
    fi
fi

# ── Download binary (skipped if a working one exists and is unconfigured) ─────
case "$(uname -m)" in
    x86_64|amd64)  ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    armv6l|armv7l|arm*) ARCH=arm ;;
    *) error "Unsupported architecture: $(uname -m)" ;;
esac

if [ "${ALREADY_INSTALLED}" = "true" ] && [ ! -f "${SERVICE_FILE}" ] && bin_works "${BIN}"; then
    info "Working binary already present and no service configured; keeping it."
else
    info "Downloading wicket-agent (${ARCH}) from ${WICKET_PUBLIC_URL}..."
    TMP="$(mktemp)"
    trap 'rm -f "${TMP}"' EXIT
    curl -fsSL --output "${TMP}" "${WICKET_PUBLIC_URL}/agent/download?arch=${ARCH}"
    chmod +x "${TMP}"
    bin_works "${TMP}" || error "Downloaded binary does not run on this machine"
    mv "${TMP}" "${BIN}"
    info "Installed to ${BIN}"
fi

# Plain update of an existing service: just restart
if [ "${ALREADY_INSTALLED}" = "true" ] && [ -f "${SERVICE_FILE}" ] && [ "${RECONFIGURE}" = "false" ]; then
    info "Restarting service with updated binary..."
    systemctl restart "${SERVICE_NAME}"
    info "Done. Logs: journalctl -u ${SERVICE_NAME} -f"
    exit 0
fi

# ── Generate WireGuard keypair ─────────────────────────────────────────────────
info "Generating WireGuard keypair..."
KEYGEN=$(${INSTALL_DIR}/wicket-agent -generate-key 2>&1)
PRIVATE_KEY=$(echo "${KEYGEN}" | grep "^PRIVATE_KEY=" | cut -d= -f2-)
PUBLIC_KEY=$(echo "${KEYGEN}" | grep "^Public key:" | awk '{print $NF}')
[ -z "${PRIVATE_KEY}" ] && error "Failed to generate keypair"
info "Public key: ${PUBLIC_KEY}"

# ── Configuration prompts ──────────────────────────────────────────────────────
echo ""
echo "=== wicket-agent configuration ==="
echo ""

if [ -z "${AGENT_TOKEN:-}" ]; then
    exec < /dev/tty
    read -rp "Agent token (from Wicket admin > Agents > Register): " AGENT_TOKEN
fi
[ -z "${AGENT_TOKEN}" ] && error "Token is required"

if [ -z "${WICKET_SERVER:-}" ]; then
    # Default: wss:// version of public portal, same path /agent/connect
    DEFAULT_SERVER="$(echo "${WICKET_PUBLIC_URL}" | sed 's|^http:|ws:|;s|^https:|wss:|')/agent/connect"
    exec < /dev/tty
    read -rp "Wicket server WebSocket URL [${DEFAULT_SERVER}]: " WICKET_SERVER
    WICKET_SERVER="${WICKET_SERVER:-${DEFAULT_SERVER}}"
fi

if [ -z "${WG_IFACE:-}" ]; then
    exec < /dev/tty
    read -rp "WireGuard interface [wg1]: " WG_IFACE
    WG_IFACE="${WG_IFACE:-wg1}"
fi

if [ -z "${WG_PORT:-}" ]; then
    exec < /dev/tty
    read -rp "WireGuard listen port [51820]: " WG_PORT
    WG_PORT="${WG_PORT:-51820}"
fi

# ── Save private key ───────────────────────────────────────────────────────────
echo "${PRIVATE_KEY}" > "${KEY_FILE}"
chmod 600 "${KEY_FILE}"
info "Private key saved to ${KEY_FILE}"

# ── Create systemd service ─────────────────────────────────────────────────────
info "Creating systemd service..."
(umask 177; cat > "${SERVICE_FILE}" << SVCEOF
[Unit]
Description=Wicket VPN Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${INSTALL_DIR}/wicket-agent -server ${WICKET_SERVER} -token ${AGENT_TOKEN} -interface ${WG_IFACE} -listen-port ${WG_PORT} -private-key ${PRIVATE_KEY}
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
SVCEOF
)
chmod 600 "${SERVICE_FILE}"

systemctl daemon-reload
systemctl enable "${SERVICE_NAME}"
systemctl start "${SERVICE_NAME}"

echo ""
info "wicket-agent installed and running!"
info "  Status: systemctl status ${SERVICE_NAME}"
info "  Logs:   journalctl -u ${SERVICE_NAME} -f"
info "  Remove: sudo wicket-agent remove"
echo ""
warning "Public key: ${PUBLIC_KEY}"
warning "This is sent to Wicket automatically when the agent first connects."