#!/usr/bin/env bash
# AgentWall 5-second read-only Linux VPS security self-audit (multi-stack).
# Zero external dependencies. Read-only: never modifies host state or reads secret contents.
#
# Checks:
#   1. Public TCP listeners outside loopback/Tailscale (ss -tlnH)
#   2. Host firewall status (ufw / nftables)
#   3. SSH daemon hardening (PasswordAuthentication / PermitRootLogin)
#   4. Docker published DB/cache port exposure & docker.sock permissions (if Docker installed)
#   5. Systemd exposure scores of running web/app/DB services
#   6. World-readable .env / secret & SQLite database files in /opt, /etc, /srv
#   7. Database hardening (auto-detects PostgreSQL, MySQL/MariaDB, Redis/Valkey, MongoDB)
#   8. Linux kernel auditd status
#
# Exit codes:
#   0 - No warnings or high-severity findings
#   1 - Warnings detected
#   2 - High/critical findings detected

set -euo pipefail

JSON_MODE=0
for arg in "$@"; do
  case "$arg" in
    --json) JSON_MODE=1 ;;
    -h|--help)
      cat <<'EOF'
Usage: agentwall-audit.sh [--json]

Read-only 5-second Linux VPS security posture audit (stack-agnostic):
  1. Public TCP listeners outside loopback/Tailscale (ss -tlnH)
  2. Host firewall status (ufw / nftables)
  3. SSH daemon configuration (PasswordAuthentication / PermitRootLogin)
  4. Docker UFW-bypass published DB/cache ports & docker.sock permissions
  5. Systemd exposure scores of running web/app/DB services
  6. World-readable .env / secret / SQLite (.db/.sqlite3) files
  7. Database checks (PostgreSQL RLS, MySQL/MariaDB bind, Redis/Valkey auth, MongoDB auth)
  8. Linux kernel auditd status

Exit codes: 0=clean, 1=warnings, 2=high/critical findings.
EOF
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

if [[ "$JSON_MODE" -eq 0 && -t 1 && -z "${NO_COLOR:-}" ]]; then
  C_RESET=$'\033[0m'
  C_BOLD=$'\033[1m'
  C_RED=$'\033[31m'
  C_YELLOW=$'\033[33m'
  C_GREEN=$'\033[32m'
  C_CYAN=$'\033[36m'
  C_DIM=$'\033[2m'
else
  C_RESET=""
  C_BOLD=""
  C_RED=""
  C_YELLOW=""
  C_GREEN=""
  C_CYAN=""
  C_DIM=""
fi

HIGH_COUNT=0
WARN_COUNT=0
PASS_COUNT=0
SKIP_COUNT=0

declare -a JSON_ITEMS=()

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\t'/\\t}"
  printf '%s' "$s"
}

record_check() {
  local id="$1"
  local status="$2"   # pass | warn | high | skip
  local summary="$3"
  local detail="${4:-}"

  case "$status" in
    high) HIGH_COUNT=$((HIGH_COUNT + 1)) ;;
    warn) WARN_COUNT=$((WARN_COUNT + 1)) ;;
    pass) PASS_COUNT=$((PASS_COUNT + 1)) ;;
    skip) SKIP_COUNT=$((SKIP_COUNT + 1)) ;;
  esac

  JSON_ITEMS+=("{\"id\":\"$(json_escape "$id")\",\"status\":\"$(json_escape "$status")\",\"summary\":\"$(json_escape "$summary")\",\"detail\":\"$(json_escape "$detail")\"}")

  if [[ "$JSON_MODE" -eq 0 ]]; then
    local badge
    case "$status" in
      high) badge="${C_RED}[HIGH]${C_RESET}" ;;
      warn) badge="${C_YELLOW}[WARN]${C_RESET}" ;;
      pass) badge="${C_GREEN}[PASS]${C_RESET}" ;;
      skip) badge="${C_DIM}[SKIP]${C_RESET}" ;;
    esac
    printf '  %s %s\n' "$badge" "$summary"
    if [[ -n "$detail" ]]; then
      printf '         %s%s%s\n' "$C_DIM" "$detail" "$C_RESET"
    fi
  fi
}

is_loopback_or_tailscale_ep() {
  local ep="$1"
  local low="${ep,,}"
  [[ "$low" == 127.* ]] && return 0
  [[ "$low" == "[::1]:"* || "$low" == "::1:"* || "$low" == "[::1]%"* ]] && return 0
  [[ "$low" == *"%lo:"* || "$low" == *"%tailscale"* ]] && return 0
  [[ "$low" == "[fd7a:115c:a1e0:"* || "$low" == "fd7a:115c:a1e0:"* ]] && return 0
  # Non-routable IPv6 link-local (fe80::/10) and multicast (ff00::/8) sockets (e.g. DHCPv6)
  [[ "$low" =~ ^\[?fe[89ab][0-9a-f]: ]] && return 0
  [[ "$low" =~ ^\[?ff[0-9a-f]{2}: ]] && return 0
  # IPv4 multicast (224.0.0.0/4)
  if [[ "$low" =~ ^([0-9]+)\. ]]; then
    local first_oct="${BASH_REMATCH[1]}"
    if (( first_oct >= 224 && first_oct <= 239 )); then
      return 0
    fi
  fi
  if [[ "$low" =~ ^100\.([0-9]+)\. ]]; then
    local oct="${BASH_REMATCH[1]}"
    if (( oct >= 64 && oct <= 127 )); then
      return 0
    fi
  fi
  return 1
}

if [[ "$JSON_MODE" -eq 0 ]]; then
  printf '%sAgentWall VPS Security Self-Audit%s (read-only, multi-stack)\n' "$C_BOLD$C_CYAN" "$C_RESET"
  printf '%sHost:%s %s  %sKernel:%s %s\n\n' "$C_DIM" "$C_RESET" "$(hostname 2>/dev/null || echo unknown)" "$C_DIM" "$C_RESET" "$(uname -r 2>/dev/null || echo unknown)"
fi

# ---------------------------------------------------------------------------
# 1. Open Public TCP & UDP Ports (ss -tulnH)
# ---------------------------------------------------------------------------
if command -v ss >/dev/null 2>&1; then
  unexpected_ports=()
  public_ssh=0
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    proto="$(awk '{print $1}' <<< "$line")"
    local_ep="$(awk '{print $5}' <<< "$line")"
    [[ -z "$local_ep" ]] && continue
    if is_loopback_or_tailscale_ep "$local_ep"; then
      continue
    fi
    port="${local_ep##*:}"
    if [[ "$proto" == tcp* && ( "$port" == "80" || "$port" == "443" ) ]]; then
      continue
    fi
    if [[ "$proto" == udp* && "$port" == "41641" ]]; then
      continue
    fi
    if [[ "$proto" == tcp* && "$port" == "22" ]]; then
      public_ssh=1
      continue
    fi
    unexpected_ports+=("${proto}:${local_ep}")
  done < <(ss -tulnH 2>/dev/null || true)

  if (( ${#unexpected_ports[@]} > 0 )); then
    record_check "public_tcp_ports" "high" \
      "Unexpected public TCP/UDP listeners detected (${#unexpected_ports[@]})" \
      "Endpoints: ${unexpected_ports[*]}"
  elif (( public_ssh == 1 )); then
    record_check "public_tcp_ports" "warn" \
      "SSH (port 22) is exposed publicly; no other unexpected ports" \
      "Bind SSH to Tailscale/WireGuard or restrict via host firewall"
  else
    record_check "public_tcp_ports" "pass" \
      "No unexpected public TCP/UDP ports exposed outside loopback/Tailscale"
  fi
else
  record_check "public_tcp_ports" "skip" "ss command not found; cannot inspect listeners"
fi

# ---------------------------------------------------------------------------
# 2. Firewall Status (ufw / nftables)
# ---------------------------------------------------------------------------
fw_checked=0
if command -v ufw >/dev/null 2>&1; then
  fw_out="$(ufw status 2>/dev/null || true)"
  if grep -qi "Status: active" <<< "$fw_out"; then
    record_check "firewall" "pass" "Host firewall active (ufw)"
    fw_checked=1
  elif grep -qi "Status: inactive" <<< "$fw_out"; then
    record_check "firewall" "high" "UFW is installed but INACTIVE" "Enable default-deny inbound firewall rules"
    fw_checked=1
  fi
fi

if (( fw_checked == 0 )) && command -v nft >/dev/null 2>&1; then
  nft_out="$(nft list ruleset 2>/dev/null || true)"
  if [[ -n "$nft_out" ]]; then
    if grep -q "policy drop" <<< "$nft_out"; then
      record_check "firewall" "pass" "Host firewall active (nftables with policy drop)"
    else
      record_check "firewall" "warn" "nftables ruleset present, verify default drop policy"
    fi
    fw_checked=1
  fi
fi

if (( fw_checked == 0 )); then
  if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    record_check "firewall" "skip" "Firewall state requires elevated privileges to inspect" "Re-run with sudo for ufw/nftables inspection"
  else
    record_check "firewall" "high" "No active ufw or nftables firewall detected"
  fi
fi

# ---------------------------------------------------------------------------
# 3. SSH Hardening (PasswordAuthentication & PermitRootLogin)
# ---------------------------------------------------------------------------
if [[ -r /etc/ssh/sshd_config ]]; then
  ssh_issues=()
  sshd_eff=""
  if command -v sshd >/dev/null 2>&1 && [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
    sshd_eff="$(sshd -T 2>/dev/null || true)"
  fi
  if [[ -n "$sshd_eff" ]]; then
    grep -qi '^passwordauthentication yes' <<< "$sshd_eff" && ssh_issues+=("PasswordAuthentication=yes")
    grep -qi '^permitrootlogin yes' <<< "$sshd_eff" && ssh_issues+=("PermitRootLogin=yes")
    if (( ${#ssh_issues[@]} > 0 )); then
      record_check "ssh_hardening" "high" \
        "SSH allows weak authentication: ${ssh_issues[*]}" \
        "Disable PasswordAuthentication and PermitRootLogin; use SSH keys / FIDO2 hardware keys"
    else
      record_check "ssh_hardening" "pass" "Effective sshd -T disables password and root password login"
    fi
  else
    # Fallback when non-root or sshd -T failed (OpenSSH defaults PasswordAuthentication to yes!)
    grep -Eiq '^[[:space:]]*PasswordAuthentication[[:space:]]+yes' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null && ssh_issues+=("PasswordAuthentication=yes")
    grep -Eiq '^[[:space:]]*PermitRootLogin[[:space:]]+yes' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null && ssh_issues+=("PermitRootLogin=yes")
    pw_explicit_no=0
    grep -Eiq '^[[:space:]]*PasswordAuthentication[[:space:]]+no' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null && pw_explicit_no=1
    if (( ${#ssh_issues[@]} > 0 )); then
      record_check "ssh_hardening" "high" \
        "SSH config enables weak authentication: ${ssh_issues[*]}" \
        "Disable PasswordAuthentication and PermitRootLogin; use SSH keys / FIDO2 hardware keys"
    elif (( pw_explicit_no == 1 )); then
      record_check "ssh_hardening" "pass" "SSH config explicitly sets PasswordAuthentication no (run sshd -T as root to verify full effective config)"
    else
      record_check "ssh_hardening" "warn" \
        "Could not verify effective sshd -T and PasswordAuthentication no is not explicitly set" \
        "Verify sshd -T as root or set PasswordAuthentication no explicitly"
    fi
  fi
else
  record_check "ssh_hardening" "skip" "sshd_config not present or unreadable"
fi

# ---------------------------------------------------------------------------
# 4. Docker Exposure & UFW Bypass Check (when Docker is running)
# ---------------------------------------------------------------------------
if command -v docker >/dev/null 2>&1; then
  docker_issues=()
  if [[ -S /var/run/docker.sock ]]; then
    sock_perm="$(stat -c '%a' /var/run/docker.sock 2>/dev/null || echo "")"
    if [[ -n "$sock_perm" && "${sock_perm: -1}" != "0" ]]; then
      docker_issues+=("/var/run/docker.sock world-accessible (mode $sock_perm)")
    fi
  fi
  # Check for containers publishing DB/cache/admin ports on 0.0.0.0 (Docker bypasses UFW!)
  if docker_ps="$(docker ps --format '{{.Names}} {{.Ports}}' 2>/dev/null)"; then
    while IFS= read -r dline; do
      [[ -z "$dline" ]] && continue
      if grep -Eq '(0\.0\.0\.0|\[::\]):(3306|5432|6379|27017|9200|8899)->' <<< "$dline"; then
        cname="$(awk '{print $1}' <<< "$dline")"
        docker_issues+=("container '$cname' publishes sensitive port on 0.0.0.0 (bypasses UFW)")
      fi
    done <<< "$docker_ps"
    if (( ${#docker_issues[@]} > 0 )); then
      record_check "docker_exposure" "high" \
        "Docker exposure issue(s) detected (${#docker_issues[@]})" \
        "${docker_issues[*]} — bind container ports to 127.0.0.1:<port>:<port>"
    else
      record_check "docker_exposure" "pass" "Docker running with no sensitive ports published on 0.0.0.0"
    fi
  else
    record_check "docker_exposure" "skip" "Docker CLI installed but daemon unreachable or requires sudo"
  fi
else
  record_check "docker_exposure" "skip" "Docker not installed"
fi

# ---------------------------------------------------------------------------
# 5. Systemd Exposure Scores for Running Web/App/DB Services
# ---------------------------------------------------------------------------
if command -v systemctl >/dev/null 2>&1 && command -v systemd-analyze >/dev/null 2>&1; then
  candidates=(caddy.service nginx.service traefik.service apache2.service httpd.service agentwall.service postgresql.service mysql.service mariadb.service redis-server.service valkey.service mongod.service)
  high_exposure=()
  ok_exposure=()
  for unit in "${candidates[@]}"; do
    if systemctl is-active --quiet "$unit" 2>/dev/null; then
      score_line="$(systemd-analyze security "$unit" 2>/dev/null | tail -n 1 || true)"
      score="$(awk '{for(i=1;i<=NF;i++) if($i ~ /^[0-9]+\.[0-9]+$/){print $i; exit}}' <<< "$score_line")"
      if [[ -n "$score" ]]; then
        is_high="$(awk -v s="$score" 'BEGIN{print (s+0 >= 5.0) ? 1 : 0}')"
        if [[ "$is_high" == "1" ]]; then
          high_exposure+=("${unit}=${score}")
        else
          ok_exposure+=("${unit}=${score}")
        fi
      fi
    fi
  done

  if (( ${#high_exposure[@]} > 0 )); then
    record_check "systemd_security" "warn" \
      "Running services with high systemd exposure (>= 5.0): ${#high_exposure[@]}" \
      "${high_exposure[*]}"
  elif (( ${#ok_exposure[@]} > 0 )); then
    record_check "systemd_security" "pass" \
      "Checked running web/app/DB systemd units have hardened exposure (< 5.0)" \
      "${ok_exposure[*]}"
  else
    record_check "systemd_security" "skip" "No known web/app/DB systemd services active on this host"
  fi
else
  record_check "systemd_security" "skip" "systemd-analyze not available"
fi

# ---------------------------------------------------------------------------
# 6. World-Readable .env / Secret & SQLite Files in /opt, /etc, /srv
# ---------------------------------------------------------------------------
world_readable=()
for search_dir in /opt /etc /srv; do
  [[ -d "$search_dir" ]] || continue
  while IFS= read -r fpath; do
    [[ -n "$fpath" ]] && world_readable+=("$fpath")
  done < <(
    find "$search_dir" -maxdepth 4 -type f -perm -0004 \
      \( -name ".env" -o -name ".env.*" -o -name "*.env" -o -name "agentwall.env" -o -name "*.sqlite" -o -name "*.sqlite3" -o -name "*.db" \) \
      ! -name "*.example" ! -name "*.sample" ! -path "/etc/pcp.env" \
      2>/dev/null | head -n 20 || true
  )
done

if (( ${#world_readable[@]} > 0 )); then
  record_check "world_readable_secrets" "high" \
    "World-readable .env/secret/SQLite files found (${#world_readable[@]})" \
    "Fix with chmod o-rwx: ${world_readable[*]}"
else
  record_check "world_readable_secrets" "pass" \
    "No world-readable .env or SQLite DB files detected in /opt, /etc, or /srv"
fi

# ---------------------------------------------------------------------------
# 7. Multi-Database Hardening (PostgreSQL, MySQL/MariaDB, Redis/Valkey, MongoDB)
# ---------------------------------------------------------------------------
db_any_found=0

# 7a. PostgreSQL FORCE ROW LEVEL SECURITY
if command -v psql >/dev/null 2>&1; then
  db_any_found=1
  pg_query="SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relkind='r' AND n.nspname='public' AND NOT c.relforcerowsecurity;"
  if pg_res="$(psql -AtX -c "$pg_query" 2>/dev/null)"; then
    if [[ "$pg_res" =~ ^[0-9]+$ ]]; then
      if (( pg_res > 0 )); then
        record_check "postgres_rls" "warn" \
          "PostgreSQL public schema has ${pg_res} table(s) without FORCE ROW LEVEL SECURITY" \
          "Audit multi-tenant tables and apply ALTER TABLE ... FORCE ROW LEVEL SECURITY"
      else
        record_check "postgres_rls" "pass" \
          "All public PostgreSQL tables have FORCE ROW LEVEL SECURITY enabled"
      fi
    else
      record_check "postgres_rls" "skip" "Unexpected psql output; skipped RLS check"
    fi
  else
    record_check "postgres_rls" "skip" "PostgreSQL client present; run as postgres user to inspect RLS"
  fi
fi

# 7b. MySQL / MariaDB bind-address check (scan all active config files)
my_found=0
my_public=()
for my_cfg in /etc/mysql/mysql.conf.d/*.cnf /etc/mysql/mariadb.conf.d/*.cnf /etc/my.cnf; do
  [[ -r "$my_cfg" ]] || continue
  my_found=1
  if grep -Eiq '^[[:space:]]*bind-address[[:space:]]*=[[:space:]]*(0\.0\.0\.0|::|\*)' "$my_cfg"; then
    my_public+=("$my_cfg")
  fi
done
if (( my_found == 1 )); then
  db_any_found=1
  if (( ${#my_public[@]} > 0 )); then
    record_check "mysql_bind" "high" \
      "MySQL/MariaDB binds publicly in ${my_public[*]}" \
      "Set bind-address = 127.0.0.1 unless isolated on a private network"
  else
    record_check "mysql_bind" "pass" "MySQL/MariaDB configs do not bind 0.0.0.0"
  fi
fi

# 7c. Redis / Valkey auth & bind check (scan all config files)
r_found=0
r_issues=()
r_has_auth=0
for r_cfg in /etc/redis/redis.conf /etc/redis/redis.conf.d/*.conf /etc/valkey/valkey.conf /etc/valkey/valkey.conf.d/*.conf; do
  [[ -r "$r_cfg" ]] || continue
  r_found=1
  if grep -Eiq '^[[:space:]]*protected-mode[[:space:]]+no' "$r_cfg"; then
    r_issues+=("protected-mode=no(${r_cfg})")
  fi
  if grep -Eiq '^[[:space:]]*(requirepass|aclfile|user[[:space:]]+default[[:space:]].*>)' "$r_cfg"; then
    r_has_auth=1
  fi
done
if (( r_found == 1 )); then
  db_any_found=1
  if (( r_has_auth == 0 )); then
    r_issues+=("no requirepass/ACL detected")
  fi
  if (( ${#r_issues[@]} > 0 )); then
    record_check "redis_hardening" "warn" \
      "Redis/Valkey: ${r_issues[*]}" \
      "Bind strictly to 127.0.0.1, enable protected-mode yes, and configure requirepass/ACL"
  else
    record_check "redis_hardening" "pass" "Redis/Valkey enforces authentication and protected mode"
  fi
fi

# 7d. MongoDB authorization & bindIp check (ignore comments, catch bindIpAll)
if [[ -r /etc/mongod.conf ]]; then
  db_any_found=1
  m_issues=()
  if grep -Eiq '^[[:space:]]*bindIp:[[:space:]]*[^#]*(0\.0\.0\.0|::)' /etc/mongod.conf || \
     grep -Eiq '^[[:space:]]*bindIpAll:[[:space:]]*true' /etc/mongod.conf; then
    m_issues+=("public bindIp/bindIpAll")
  fi
  if ! grep -Eiq '^[[:space:]]*authorization:[[:space:]]*enabled' /etc/mongod.conf; then
    m_issues+=("authorization not enabled")
  fi
  if (( ${#m_issues[@]} > 0 )); then
    record_check "mongodb_hardening" "high" \
      "MongoDB (/etc/mongod.conf): ${m_issues[*]}" \
      "Bind strictly to 127.0.0.1 and set security.authorization: enabled"
  else
    record_check "mongodb_hardening" "pass" "MongoDB (/etc/mongod.conf) binds locally with authorization enabled"
  fi
fi

if (( db_any_found == 0 )); then
  record_check "database_hardening" "skip" "No local PostgreSQL/MySQL/Redis/MongoDB config detected (SQLite/managed DB checked via file permissions & ports)"
fi

# ---------------------------------------------------------------------------
# 8. Kernel auditd Status
# ---------------------------------------------------------------------------
if command -v systemctl >/dev/null 2>&1; then
  if systemctl is-active --quiet auditd 2>/dev/null; then
    if command -v auditctl >/dev/null 2>&1 && [[ "${EUID:-$(id -u)}" -eq 0 ]]; then
      rule_count="$(auditctl -l 2>/dev/null | grep -vc '^No rules' || true)"
      if (( rule_count > 0 )); then
        record_check "auditd" "pass" "auditd is active with ${rule_count} loaded kernel rule(s)"
      else
        record_check "auditd" "warn" "auditd is active but has 0 loaded rules" "Install deploy/auditd-web-uids.rules.sh"
      fi
    else
      record_check "auditd" "pass" "auditd service is active"
    fi
  else
    record_check "auditd" "warn" "auditd is not active" "Enable auditd for kernel execve detection on web service UIDs"
  fi
else
  record_check "auditd" "skip" "systemctl unavailable; cannot check auditd"
fi

# ---------------------------------------------------------------------------
# Summary & Exit Code
# ---------------------------------------------------------------------------
EXIT_CODE=0
if (( HIGH_COUNT > 0 )); then
  EXIT_CODE=2
elif (( WARN_COUNT > 0 )); then
  EXIT_CODE=1
fi

if [[ "$JSON_MODE" -eq 1 ]]; then
  printf '{"summary":{"high":%d,"warn":%d,"pass":%d,"skip":%d,"exit_code":%d},"checks":[' \
    "$HIGH_COUNT" "$WARN_COUNT" "$PASS_COUNT" "$SKIP_COUNT" "$EXIT_CODE"
  for i in "${!JSON_ITEMS[@]}"; do
    (( i > 0 )) && printf ','
    printf '%s' "${JSON_ITEMS[$i]}"
  done
  printf ']}\n'
else
  printf '\n%sSummary:%s %s%d high%s, %s%d warn%s, %s%d pass%s, %s%d skip%s\n' \
    "$C_BOLD" "$C_RESET" \
    "$C_RED" "$HIGH_COUNT" "$C_RESET" \
    "$C_YELLOW" "$WARN_COUNT" "$C_RESET" \
    "$C_GREEN" "$PASS_COUNT" "$C_RESET" \
    "$C_DIM" "$SKIP_COUNT" "$C_RESET"
fi

exit "$EXIT_CODE"
