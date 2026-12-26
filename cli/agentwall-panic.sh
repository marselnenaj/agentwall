#!/usr/bin/env bash
# AgentWall Break-Glass Incident Response & Zero-Downtime Secret Rotation CLI.
#
# Modes:
#   --snapshot [--out-dir DIR]
#       Capture a sealed (SHA256SUMS), secret-redacted forensic evidence bundle
#       BEFORE stopping any services (sockets, redacted processes, fileless/deleted
#       binaries, persistence checks, auditd web-exec events, audit log verification).
#
#   --verify-audit [PATH]
#       Verify the SHA-256 hash chain of AgentWall's tamper-evident audit.jsonl.
#
#   --rotate-secrets [--env-file PATH] [--rotate-hmac] [--no-restart] [--apply]
#       Zero-downtime Phase 1 rotation: moves AGENTWALL_INTERNAL_TOKEN to
#       AGENTWALL_INTERNAL_TOKEN_PREVIOUS, mints fresh 256-bit token + fresh random
#       AGENTWALL_LURE_PREFIX, writes atomically. Dry-run unless --apply is passed.
#
#   --finalize-rotation [--env-file PATH] [--no-restart] [--apply]
#       Zero-downtime Phase 2 cleanup: removes AGENTWALL_INTERNAL_TOKEN_PREVIOUS
#       once edge proxies/apps have reloaded the new token. Dry-run unless --apply.
#
#   --lockdown --services "svc1,svc2" [--out-dir DIR] [--apply]
#       Takes a forensic --snapshot FIRST, then stops ONLY the specified public-ingress
#       services while hard-refusing to stop SSH, Tailscale, networking, or auditd.
#       Dry-run unless --apply is passed.

set -euo pipefail

umask 077

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
# Never inherit caller PYTHONPATH when invoked via sudo
export PYTHONPATH="${REPO_ROOT}"

MODE=""
APPLY=0
FORCE=0
ROTATE_HMAC=0
NO_RESTART=0
ENV_FILE="${AGENTWALL_ENV_FILE:-/etc/agentwall/agentwall.env}"
AUDIT_PATH="${AGENTWALL_AUDIT_LOG:-/var/lib/agentwall/audit.jsonl}"
OUT_DIR=""
SERVICES_CSV=""

# Hard-protected services that --lockdown will ALWAYS refuse to stop (anti-self-lockout)
PROTECTED_SERVICES_RE='^(ssh|sshd|ssh@[^[:space:]]+|sshd@[^[:space:]]+|tailscaled|systemd-networkd|systemd-resolved|networking|NetworkManager|auditd|agentwall|agentwall-sentinel|ufw|nftables|firewalld|dbus|dbus-broker|wg-quick@[a-zA-Z0-9._-]+)(\.service|\.socket|\.timer)?$'

usage() {
  cat <<'EOF'
Usage: agentwall-panic.sh <mode> [options]

Modes:
  --snapshot [--out-dir DIR]
      Capture sealed, secret-redacted forensic snapshot (read-only, safe anytime).
  --verify-audit [PATH]
      Verify SHA-256 hash chain of audit.jsonl (exit 0=intact, 1=tampered).
  --rotate-secrets [--env-file PATH] [--rotate-hmac] [--no-restart] [--apply]
      Phase 1 zero-downtime secret rotation (keeps previous token active as grace).
  --finalize-rotation [--env-file PATH] [--no-restart] [--apply]
      Phase 2 rotation cleanup (removes AGENTWALL_INTERNAL_TOKEN_PREVIOUS).
  --lockdown --services "cloudflared,caddy" [--out-dir DIR] [--apply]
      Capture --snapshot FIRST, then stop specified public ingress services
      (hard-refuses to touch SSH, Tailscale, networking, or auditd).

Safety:
  All mutating modes (--rotate-secrets, --finalize-rotation, --lockdown) default
  to DRY-RUN unless --apply is explicitly passed.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --snapshot)
      MODE="snapshot"
      shift
      ;;
    --verify-audit)
      MODE="verify-audit"
      if [[ $# -ge 2 && "$2" != --* ]]; then
        AUDIT_PATH="$2"
        shift 2
      else
        shift
      fi
      ;;
    --rotate-secrets)
      MODE="rotate-secrets"
      shift
      ;;
    --finalize-rotation)
      MODE="finalize-rotation"
      shift
      ;;
    --lockdown)
      MODE="lockdown"
      shift
      ;;
    --apply)
      APPLY=1
      shift
      ;;
    --force)
      FORCE=1
      shift
      ;;
    --rotate-hmac)
      ROTATE_HMAC=1
      shift
      ;;
    --no-restart)
      NO_RESTART=1
      shift
      ;;
    --env-file)
      [[ $# -ge 2 ]] || { echo "Missing value for --env-file" >&2; exit 2; }
      ENV_FILE="$2"
      shift 2
      ;;
    --out-dir)
      [[ $# -ge 2 ]] || { echo "Missing value for --out-dir" >&2; exit 2; }
      OUT_DIR="$2"
      shift 2
      ;;
    --services)
      [[ $# -ge 2 ]] || { echo "Missing value for --services" >&2; exit 2; }
      SERVICES_CSV="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ -z "$MODE" ]]; then
  usage >&2
  exit 2
fi

redact_stream() {
  python3 -c '
import re, sys
patterns = [
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)((?:token|secret|password|passwd|api[_-]?key|auth|hmac)\s*[=:]\s*)[^\s\"'\'';,&]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(--(?:token|secret|password|passwd|api[-_]?key|auth[-_]?token|auth)\s+)[^\s\"'\'']+"), r"\1[REDACTED]"),
    (re.compile(r"((?:^|\s)(?:-a|--pass(?:word)?)\s+)[^\s\"'\'']+"), r"\1[REDACTED]"),
    (re.compile(r"((?:^|\s)-p)[^\s\"'\'']{3,}"), r"\1[REDACTED]"),
    (re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]*:)[^@\s/]+@"), r"\1[REDACTED]@"),
]
for line in sys.stdin:
    for rx, rep in patterns:
        line = rx.sub(rep, line)
    sys.stdout.write(line)
'
}

do_verify_audit() {
  if [[ ! -f "$AUDIT_PATH" ]]; then
    echo "Audit log not found: $AUDIT_PATH" >&2
    return 2
  fi
  python3 -m agentwall.daemon --verify-audit "$AUDIT_PATH"
}

do_snapshot() {
  local base_dir="$OUT_DIR"
  if [[ -z "$base_dir" ]]; then
    if [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
      base_dir="/var/backups/agentwall-snapshots"
    else
      base_dir="${HOME:-/root}/.agentwall-snapshots"
    fi
  fi

  # Verify no symlink traversal and (when running as root) strictly root-owned non-writable hierarchy
  python3 - "$base_dir" <<'PYEOF'
import os, stat, sys
from pathlib import Path
p = Path(sys.argv[1])
if p.is_symlink():
    print(f"Refusing symlinked snapshot directory: {p}", file=sys.stderr)
    raise SystemExit(2)
is_root = os.geteuid() == 0
cur = p if p.is_absolute() else (Path.cwd() / p)
# Check existing path and all existing ancestors
for anc in (cur, *cur.parents):
    if anc.exists() or anc.is_symlink():
        st = os.lstat(anc)
        if stat.S_ISLNK(st.st_mode):
            print(f"Refusing symlink ancestor in snapshot path: {anc}", file=sys.stderr)
            raise SystemExit(2)
        if is_root and (st.st_uid != 0 or (st.st_mode & 0o022)):
            print(f"Refusing non-root or group/world-writable snapshot path ancestor: {anc}", file=sys.stderr)
            raise SystemExit(2)
PYEOF
  mkdir -p -m 0700 "$base_dir"
  if [[ -L "$base_dir" ]]; then
    echo "Refusing symlinked snapshot directory: $base_dir" >&2
    exit 2
  fi

  local ts
  ts="$(date -u +%Y%m%dT%H%M%SZ)"
  local bundle
  bundle="$(mktemp -d -p "$base_dir" "snapshot-${ts}-XXXXXX")"
  chmod 0700 "$bundle"

  echo "[agentwall-panic] Capturing forensic snapshot into ${bundle} ..."

  # 00: Host metadata
  {
    echo "captured_utc=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "hostname=$(hostname 2>/dev/null || echo unknown)"
    echo "kernel=$(uname -a 2>/dev/null || echo unknown)"
    echo "uptime=$(uptime 2>/dev/null || echo unknown)"
  } > "${bundle}/00-host.txt"

  # 01: Live sockets (listening + established C2/reverse-shell proof)
  {
    echo "=== LISTENING SOCKETS (ss -tulnp) ==="
    ss -tulnp 2>/dev/null || echo "(ss unavailable)"
    echo ""
    echo "=== ESTABLISHED TCP CONNECTIONS (ss -tnp state established) ==="
    ss -tnp state established 2>/dev/null || echo "(ss unavailable)"
  } > "${bundle}/01-sockets.txt"

  # 02: Running processes (secret-redacted!)
  {
    ps -eo pid,ppid,user,lstart,comm,args 2>/dev/null | redact_stream || echo "(ps unavailable)"
  } > "${bundle}/02-processes.txt"

  # 03: Fileless / deleted executables & LD_PRELOAD rootkit check
  {
    echo "=== DELETED / MEMFD EXECUTABLES ==="
    ls -l /proc/[0-9]*/exe 2>/dev/null | grep -E 'deleted|memfd' || echo "(none detected)"
    echo ""
    echo "=== /etc/ld.so.preload ==="
    if [[ -f /etc/ld.so.preload ]]; then
      cat /etc/ld.so.preload 2>/dev/null || echo "(unreadable)"
    else
      echo "(absent - normal)"
    fi
  } > "${bundle}/03-fileless-and-preload.txt"

  # 04: Persistence checks (cron, recent systemd edits, authorized_keys SHA-256 hashes only)
  {
    echo "=== SYSTEMD UNITS MODIFIED IN LAST 72 HOURS ==="
    find /etc/systemd/system -maxdepth 3 -type f -mtime -3 -ls 2>/dev/null || true
    echo ""
    echo "=== CRON ENTRIES ==="
    ls -la /etc/cron.d /var/spool/cron/crontabs 2>/dev/null || true
    echo ""
    echo "=== AUTHORIZED_KEYS SHA-256 FINGERPRINTS (NO RAW KEYS) ==="
    find /root /home -maxdepth 3 -type f -name "authorized_keys*" -exec sha256sum {} + 2>/dev/null || true
  } > "${bundle}/04-persistence.txt"

  # 05: Kernel auditd web-exec alerts & recent logins
  {
    echo "=== RECENT LOGINS (last -n 20) ==="
    last -n 20 2>/dev/null || true
    echo ""
    echo "=== AUDITD agentwall_web_exec EVENTS (REDACTED) ==="
    if command -v ausearch >/dev/null 2>&1; then
      ausearch -k agentwall_web_exec -ts recent 2>/dev/null | redact_stream | tail -n 100 || echo "(no matching events)"
    else
      echo "(ausearch unavailable)"
    fi
  } > "${bundle}/05-auditd-and-auth.txt"

  # 06: AgentWall health & symlink/size-safe tamper-evident audit verification
  {
    echo "=== AGENTWALL HEALTH ==="
    curl -sf --max-time 2 http://127.0.0.1:8899/health 2>/dev/null || echo "(agentwall health unreachable)"
    echo ""
    echo "=== AUDIT LOG HASH-CHAIN VERIFICATION ==="
    if [[ -L "$AUDIT_PATH" ]]; then
      echo "(REFUSED: audit path is a symlink: ${AUDIT_PATH})"
    elif [[ -f "$AUDIT_PATH" ]]; then
      audit_sz="$(stat -c '%s' "$AUDIT_PATH" 2>/dev/null || echo 0)"
      if (( audit_sz > 52428800 )); then
        echo "(SKIPPED: audit log exceeds 50 MiB safety cap: ${audit_sz} bytes)"
      else
        if command -v timeout >/dev/null 2>&1; then
          timeout -k 5 10 python3 -m agentwall.daemon --verify-audit "$AUDIT_PATH" 2>&1 || true
        else
          python3 -m agentwall.daemon --verify-audit "$AUDIT_PATH" 2>&1 || true
        fi
        head -c 52428800 "$AUDIT_PATH" > "${bundle}/06-audit.jsonl" 2>/dev/null || true
      fi
    else
      echo "(no audit log at ${AUDIT_PATH})"
    fi
  } > "${bundle}/06-agentwall-state.txt"

  # Seal bundle with SHA-256 manifest
  (
    cd "$bundle"
    sha256sum 0* > SHA256SUMS
  )
  chmod 0600 "${bundle}"/*

  echo "[agentwall-panic] Snapshot sealed: ${bundle}"
  echo "[agentwall-panic] Verify integrity anytime with: (cd '${bundle}' && sha256sum -c SHA256SUMS)"
}

do_rotate_secrets() {
  local phase="$1" # start | finalize
  if [[ ! -f "$ENV_FILE" ]]; then
    echo "Environment file not found: $ENV_FILE" >&2
    exit 1
  fi
  if [[ -L "$ENV_FILE" ]]; then
    echo "Refusing to modify symlinked env file: $ENV_FILE" >&2
    exit 2
  fi

  if [[ "$APPLY" -ne 1 ]]; then
    echo "[DRY_RUN] Would perform zero-downtime secret rotation (${phase}) on ${ENV_FILE}:"
    if [[ "$phase" == "start" ]]; then
      echo "[DRY_RUN]   - Move current AGENTWALL_INTERNAL_TOKEN -> AGENTWALL_INTERNAL_TOKEN_PREVIOUS"
      echo "[DRY_RUN]   - Generate fresh 256-bit AGENTWALL_INTERNAL_TOKEN"
      echo "[DRY_RUN]   - Generate fresh randomized AGENTWALL_LURE_PREFIX"
      if [[ "$ROTATE_HMAC" -eq 1 ]]; then
        echo "[DRY_RUN]   - Rotate AGENTWALL_HMAC_SECRET (NOTE: invalidates previously issued honeytokens)"
      fi
      echo "[DRY_RUN]   - Atomically replace ${ENV_FILE} preserving owner/group/mode"
      [[ "$NO_RESTART" -eq 0 ]] && echo "[DRY_RUN]   - Restart agentwall.service (grace token keeps Caddy/Nginx/Node online)"
    else
      echo "[DRY_RUN]   - Remove AGENTWALL_INTERNAL_TOKEN_PREVIOUS from ${ENV_FILE}"
      [[ "$NO_RESTART" -eq 0 ]] && echo "[DRY_RUN]   - Restart agentwall.service (old token immediately revoked)"
    fi
    echo "[DRY_RUN] Re-run with --apply to execute."
    return 0
  fi

  python3 - "$ENV_FILE" "$phase" "$ROTATE_HMAC" "$FORCE" <<'PYEOF'
import os, secrets, stat, sys
from pathlib import Path

env_path = Path(sys.argv[1])
phase = sys.argv[2]
rotate_hmac = sys.argv[3] == "1"
force_rotate = sys.argv[4] == "1"

rfd = os.open(env_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
try:
    st = os.fstat(rfd)
    if not stat.S_ISREG(st.st_mode):
        raise SystemExit(f"Refusing non-regular env file: {env_path}")
    with os.fdopen(rfd, "r", encoding="utf-8") as rfh:
        lines = rfh.read().splitlines()
except Exception:
    try:
        os.close(rfd)
    except OSError:
        pass
    raise

kv: dict[str, str] = {}
for line in lines:
    s = line.strip()
    if s and not s.startswith("#") and "=" in s:
        k, v = s.split("=", 1)
        kv[k.strip()] = v.strip()

updates: dict[str, str | None] = {}
if phase == "start":
    if kv.get("AGENTWALL_INTERNAL_TOKEN_PREVIOUS") and not force_rotate:
        raise SystemExit(
            "REFUSED: AGENTWALL_INTERNAL_TOKEN_PREVIOUS is already set (a rotation is in progress). "
            "Reload your proxies and run --finalize-rotation --apply first, or pass --force to override."
        )
    old_tok = kv.get("AGENTWALL_INTERNAL_TOKEN", "")
    old_lure = kv.get("AGENTWALL_LURE_PREFIX", "")
    new_tok = secrets.token_hex(32)
    lure_roots = ("/_ops/v2", "/_internal/api", "/_sys/v1", "/_edge/sync", "/_meta/v2")
    new_lure = f"{secrets.choice(lure_roots)}/{secrets.token_hex(4)}/"
    updates["AGENTWALL_INTERNAL_TOKEN"] = new_tok
    if old_tok:
        updates["AGENTWALL_INTERNAL_TOKEN_PREVIOUS"] = old_tok
    updates["AGENTWALL_LURE_PREFIX"] = new_lure
    if old_lure:
        updates["AGENTWALL_LURE_PREFIX_PREVIOUS"] = old_lure
    if rotate_hmac:
        updates["AGENTWALL_HMAC_SECRET"] = secrets.token_hex(32)
elif phase == "finalize":
    updates["AGENTWALL_INTERNAL_TOKEN_PREVIOUS"] = None
    updates["AGENTWALL_LURE_PREFIX_PREVIOUS"] = None
else:
    raise SystemExit(f"Unknown phase: {phase}")

out_lines: list[str] = []
written: set[str] = set()
for line in lines:
    s = line.strip()
    if s and not s.startswith("#") and "=" in s:
        k = s.split("=", 1)[0].strip()
        if k in updates:
            val = updates[k]
            written.add(k)
            if val is not None:
                out_lines.append(f"{k}={val}")
            continue
    out_lines.append(line)

for k, val in updates.items():
    if k not in written and val is not None:
        out_lines.append(f"{k}={val}")

tmp_path = env_path.with_name(f".{env_path.name}.rot.{os.getpid()}.{secrets.token_hex(4)}")
flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
fd = os.open(tmp_path, flags, 0o600)
try:
    safe_mode = stat.S_IMODE(st.st_mode) & 0o640
    try:
        os.fchown(fd, st.st_uid, st.st_gid)
    except PermissionError:
        pass
    os.fchmod(fd, safe_mode)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out_lines) + "\n")
    os.replace(tmp_path, env_path)
except Exception:
    try:
        os.unlink(tmp_path)
    except OSError:
        pass
    raise

if phase == "start":
    print(f"[agentwall-panic] Rotated secrets atomically in {env_path}.")
    print(f"[agentwall-panic] New lure prefix: {updates['AGENTWALL_LURE_PREFIX']}")
    print("[agentwall-panic] Previous token kept active in AGENTWALL_INTERNAL_TOKEN_PREVIOUS (zero-downtime grace).")
else:
    print(f"[agentwall-panic] Finalized rotation in {env_path}: AGENTWALL_INTERNAL_TOKEN_PREVIOUS removed.")
PYEOF

  if [[ "$NO_RESTART" -eq 0 ]] && command -v systemctl >/dev/null 2>&1; then
    if systemctl is-active --quiet agentwall.service 2>/dev/null; then
      systemctl restart agentwall.service
      echo "[agentwall-panic] Restarted agentwall.service."
    fi
  fi

  if [[ "$phase" == "start" ]]; then
    echo "[agentwall-panic] NEXT STEPS:"
    echo "  1. Reload Caddy/Nginx/Node with the new AGENTWALL_INTERNAL_TOKEN & AGENTWALL_LURE_PREFIX."
    echo "  2. Run: sudo bash cli/agentwall-panic.sh --finalize-rotation --apply"
  fi
}

do_lockdown() {
  if [[ -z "$SERVICES_CSV" ]]; then
    echo "--lockdown requires --services \"svc1,svc2\" (e.g. cloudflared,caddy)." >&2
    exit 2
  fi

  IFS=',' read -r -a raw_svcs <<< "$SERVICES_CSV"
  declare -a target_svcs=()
  for raw in "${raw_svcs[@]}"; do
    svc="${raw//[[:space:]]/}"
    [[ -z "$svc" ]] && continue
    if [[ ! "$svc" =~ ^[a-zA-Z0-9@._-]+$ ]]; then
      echo "Invalid systemd unit name: $svc" >&2
      exit 2
    fi
    if [[ "$svc" =~ $PROTECTED_SERVICES_RE ]]; then
      echo "REFUSED: '$svc' is protected against self-lockout (SSH/Tailscale/networking/auditd/agentwall)." >&2
      exit 2
    fi
    target_svcs+=("$svc")
  done

  if (( ${#target_svcs[@]} == 0 )); then
    echo "No valid services specified for --lockdown." >&2
    exit 2
  fi

  if [[ "$APPLY" -ne 1 ]]; then
    echo "[DRY_RUN] Emergency ingress lockdown plan:"
    echo "[DRY_RUN]   1. Capture forensic snapshot FIRST (preserves volatile sockets/processes)."
    echo "[DRY_RUN]   2. Stop public ingress unit(s): ${target_svcs[*]}"
    echo "[DRY_RUN]   3. Keep SSH, Tailscale, auditd, and agentwall running for safe investigation."
    echo "[DRY_RUN] Re-run with --apply to execute."
    return 0
  fi

  # ALWAYS capture forensic evidence BEFORE stopping services!
  do_snapshot

  for svc in "${target_svcs[@]}"; do
    echo "[agentwall-panic] Stopping public ingress unit: ${svc}"
    systemctl stop "$svc"
  done
  echo "[agentwall-panic] Lockdown active. SSH & Tailscale remain untouched."
}

case "$MODE" in
  snapshot) do_snapshot ;;
  verify-audit) do_verify_audit ;;
  rotate-secrets) do_rotate_secrets "start" ;;
  finalize-rotation) do_rotate_secrets "finalize" ;;
  lockdown) do_lockdown ;;
  *) echo "Unknown mode: $MODE" >&2; exit 2 ;;
esac
