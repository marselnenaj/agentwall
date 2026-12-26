#!/usr/bin/env bash
# AgentWall idempotent systemd installer.
# Generates unique per-host cryptographic secrets, randomized lure prefix,
# dedicated unprivileged users (agentwall + agentwall-sentinel), and anti-probing jitter.
# Supports DRY_RUN=1 to inspect all planned actions without modifying the host.

set -euo pipefail

DRY_RUN="${DRY_RUN:-0}"
INSTALL_DIR="${INSTALL_DIR:-/opt/agentwall}"
CONFIG_DIR="${CONFIG_DIR:-/etc/agentwall}"
STATE_DIR="${STATE_DIR:-/var/lib/agentwall}"
SENTINEL_STATE_DIR="${SENTINEL_STATE_DIR:-/var/lib/agentwall-sentinel}"
SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"
SERVICE_USER="${SERVICE_USER:-agentwall}"
SENTINEL_USER="${SENTINEL_USER:-agentwall-sentinel}"

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"

log() {
  printf '[agentwall-install] %s\n' "$*"
}

run_step() {
  if [[ "$DRY_RUN" == "1" ]]; then
    printf '[DRY_RUN] %s\n' "$*"
  else
    "$@"
  fi
}

assert_not_symlink() {
  local p="$1"
  if [[ -L "$p" ]]; then
    echo "REFUSED: symlink detected at protected path: $p" >&2
    exit 2
  fi
}

if [[ "$DRY_RUN" != "1" && "${EUID:-$(id -u)}" -ne 0 ]]; then
  echo "Run as root (or pass DRY_RUN=1 to preview)." >&2
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "python3 (3.10+) is required." >&2
  exit 1
fi

for protected_dir in "$INSTALL_DIR" "$CONFIG_DIR" "$STATE_DIR" "$SENTINEL_STATE_DIR"; do
  assert_not_symlink "$protected_dir"
done

log "Source repository: ${REPO_ROOT}"
log "Install directory: ${INSTALL_DIR}"
log "Dry run mode:      ${DRY_RUN}"

# 1. Create dedicated unprivileged system users (daemon + sentinel isolated)
if id -u "$SERVICE_USER" >/dev/null 2>&1; then
  log "System user '${SERVICE_USER}' already exists."
else
  run_step useradd --system --home-dir "$STATE_DIR" --shell /usr/sbin/nologin --comment "AgentWall defensive daemon" "$SERVICE_USER"
fi

if id -u "$SENTINEL_USER" >/dev/null 2>&1; then
  log "System user '${SENTINEL_USER}' already exists."
else
  run_step useradd --system --home-dir "$SENTINEL_STATE_DIR" --shell /usr/sbin/nologin --comment "AgentWall host runtime sentinel" "$SENTINEL_USER"
fi

# 2. Install AgentWall Python package and CLIs (read-only code owned by root)
run_step install -d -m 0755 "${INSTALL_DIR}" "${INSTALL_DIR}/agentwall" "${INSTALL_DIR}/cli"
run_step install -m 0644 "${REPO_ROOT}/agentwall/__init__.py" "${INSTALL_DIR}/agentwall/__init__.py"
run_step install -m 0644 "${REPO_ROOT}/agentwall/alerts.py" "${INSTALL_DIR}/agentwall/alerts.py"
run_step install -m 0644 "${REPO_ROOT}/agentwall/daemon.py" "${INSTALL_DIR}/agentwall/daemon.py"
run_step install -m 0644 "${REPO_ROOT}/agentwall/selftest.py" "${INSTALL_DIR}/agentwall/selftest.py"
run_step install -m 0644 "${REPO_ROOT}/agentwall/sentinel.py" "${INSTALL_DIR}/agentwall/sentinel.py"
run_step install -m 0755 "${REPO_ROOT}/cli/agentwall-audit.sh" "${INSTALL_DIR}/cli/agentwall-audit.sh"
run_step install -m 0755 "${REPO_ROOT}/cli/agentwall-panic.sh" "${INSTALL_DIR}/cli/agentwall-panic.sh"

# 3. Create isolated state & config directories with strict permissions
run_step install -d -m 0750 "$CONFIG_DIR"
run_step install -d -m 0700 "$STATE_DIR"
run_step install -d -m 0700 "$SENTINEL_STATE_DIR"
if [[ "$DRY_RUN" != "1" ]]; then
  chown root:"$SERVICE_USER" "$CONFIG_DIR"
  chown "$SERVICE_USER":"$SERVICE_USER" "$STATE_DIR"
  chown "$SENTINEL_USER":"$SENTINEL_USER" "$SENTINEL_STATE_DIR"
else
  printf '[DRY_RUN] chown root:%s %s && chown %s:%s %s && chown %s:%s %s\n' \
    "$SERVICE_USER" "$CONFIG_DIR" "$SERVICE_USER" "$SERVICE_USER" "$STATE_DIR" "$SENTINEL_USER" "$SENTINEL_USER" "$SENTINEL_STATE_DIR"
fi

# 4. Generate 0640 environment file with fresh secrets & randomized per-host lure path
ENV_FILE="${CONFIG_DIR}/agentwall.env"
assert_not_symlink "$ENV_FILE"
if [[ -f "$ENV_FILE" ]]; then
  log "Preserving existing ${ENV_FILE}"
elif [[ "$DRY_RUN" == "1" ]]; then
  printf '[DRY_RUN] generate 0640 %s with random secrets, unique AGENTWALL_LURE_PREFIX, and jitter\n' "$ENV_FILE"
else
  umask 077
  python3 - "$ENV_FILE" "$STATE_DIR" <<'PYEOF'
import os, secrets, sys
path, state_dir = sys.argv[1], sys.argv[2]
token = secrets.token_hex(32)
hmac_secret = secrets.token_hex(32)
lure_roots = ("/_ops/v2", "/_internal/api", "/_sys/v1", "/_edge/sync", "/_meta/v2")
lure_root = secrets.choice(lure_roots)
lure_slug = secrets.token_hex(4)
content = (
    "# AgentWall environment configuration (mode 0640 root:agentwall)\n"
    f"AGENTWALL_INTERNAL_TOKEN={token}\n"
    f"AGENTWALL_HMAC_SECRET={hmac_secret}\n"
    "AGENTWALL_HOST=127.0.0.1\n"
    "AGENTWALL_PORT=8899\n"
    f"AGENTWALL_AUDIT_LOG={state_dir}/audit.jsonl\n"
    "# Stealth deception tuning (match your real API key prefix; zero 'canary' giveaways):\n"
    "AGENTWALL_CANARY_PREFIX=ak_live_\n"
    "AGENTWALL_CANARY_SECONDARY_PREFIX=sk_live_\n"
    "# Anti-honeypot-detection profile ('sparse', 'node', 'python', 'go', 'java', 'php', 'ops', 'all'):\n"
    "AGENTWALL_CANARY_PROFILE=sparse\n"
    f"AGENTWALL_LURE_PREFIX={lure_root}/{lure_slug}/\n"
    "AGENTWALL_CLIENT_IP_HEADER=x-agentwall-client-ip\n"
    "AGENTWALL_THRESHOLD_JITTER=3\n"
    "AGENTWALL_TRAP_REQUIRE_TOKEN=1\n"
    "# Optional zero-TOCTOU DNS-pinned HTTPS alert channels.\n"
    "# IMPORTANT: agentwall.service sets IPAddressDeny=any by default; to enable outbound\n"
    "# HTTPS alerts or Cloudflare sync, add a systemd drop-in overriding IPAddressAllow=.\n"
    "# AGENTWALL_NTFY_URL=https://ntfy.sh/your-private-topic\n"
    "# AGENTWALL_NTFY_EXEC=/usr/local/bin/my-e2e-alert-bridge\n"
    "# AGENTWALL_WEBHOOK_URL=https://discord.com/api/webhooks/...\n"
    "# AGENTWALL_CF_API_TOKEN=\n"
    "# AGENTWALL_CF_ACCOUNT_ID=\n"
    "# AGENTWALL_CF_LIST_ID=\n"
)
flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
fd = os.open(path, flags, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    fh.write(content)
PYEOF
  chown root:"$SERVICE_USER" "$ENV_FILE"
  chmod 0640 "$ENV_FILE"
  log "Created ${ENV_FILE} with unique per-host secrets & randomized lure path."
fi

# 4b. Generate isolated 0640 sentinel env file (contains NO daemon HMAC/internal/CF secrets)
SENTINEL_ENV_FILE="${CONFIG_DIR}/sentinel.env"
assert_not_symlink "$SENTINEL_ENV_FILE"
if [[ -f "$SENTINEL_ENV_FILE" ]]; then
  log "Preserving existing ${SENTINEL_ENV_FILE}"
elif [[ "$DRY_RUN" == "1" ]]; then
  printf '[DRY_RUN] generate 0640 %s (isolated alert-only config for agentwall-sentinel)\n' "$SENTINEL_ENV_FILE"
else
  umask 077
  python3 - "$SENTINEL_ENV_FILE" "$SENTINEL_STATE_DIR" <<'PYEOF'
import os, sys
path, sentinel_dir = sys.argv[1], sys.argv[2]
content = (
    "# AgentWall Host Sentinel configuration (mode 0640 root:agentwall-sentinel)\n"
    "# Kept separate from agentwall.env so the sentinel never holds daemon HMAC or API secrets.\n"
    f"AGENTWALL_SENTINEL_COOLDOWN_FILE={sentinel_dir}/cooldowns.json\n"
    "AGENTWALL_SERVICE_NAME=agentwall.service\n"
    "AGENTWALL_SENTINEL_ALLOW_RFC1918_EGRESS=1\n"
    "# Optional alert channels for host socket/egress/watchdog findings:\n"
    "# AGENTWALL_NTFY_URL=https://ntfy.sh/your-private-topic\n"
    "# AGENTWALL_NTFY_EXEC=/usr/local/bin/my-e2e-alert-bridge\n"
    "# AGENTWALL_WEBHOOK_URL=https://discord.com/api/webhooks/...\n"
)
flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
fd = os.open(path, flags, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as fh:
    fh.write(content)
PYEOF
  chown root:"$SENTINEL_USER" "$SENTINEL_ENV_FILE"
  chmod 0640 "$SENTINEL_ENV_FILE"
  log "Created isolated ${SENTINEL_ENV_FILE} for host runtime sentinel."
fi

# 5. Install hardened systemd units
run_step install -m 0644 "${REPO_ROOT}/deploy/agentwall.service" "${SYSTEMD_DIR}/agentwall.service"
run_step install -m 0644 "${REPO_ROOT}/deploy/agentwall-sentinel.service" "${SYSTEMD_DIR}/agentwall-sentinel.service"
run_step install -m 0644 "${REPO_ROOT}/deploy/agentwall-sentinel.timer" "${SYSTEMD_DIR}/agentwall-sentinel.timer"

if command -v systemctl >/dev/null 2>&1; then
  run_step systemctl daemon-reload
  run_step systemctl enable --now agentwall.service
  run_step systemctl enable --now agentwall-sentinel.timer
else
  log "systemctl not present; skipped unit reload/enable."
fi

log "Done. Verify health with: curl -s http://127.0.0.1:8899/health"
log "Verify systemd sandboxing with: systemd-analyze security agentwall.service"
log "Remember to copy AGENTWALL_LURE_PREFIX from ${ENV_FILE} into your Caddy/Nginx/Traefik snippet."
