# Incident Response & Key Rotation Runbook (5 / 15 / 60 Minutes)

This runbook is written for solo founders and small engineering teams operating production web apps and APIs on Linux servers. It assumes an active compromise or high-confidence alert (e.g., `auditd` `agentwall_web_exec` firing on a web UID, unexpected reverse-shell egress from `agentwall.sentinel`, or a verified stealth honeytoken reuse coupled with suspicious host activity).

> **Golden Rule:** Never kill processes or reboot a suspect server before capturing volatile network and process state, and never run commands that sever your own out-of-band management path (Tailscale + hardware-key SSH).

---

## Minute 0–5: Freeze & Capture Evidence (Before Touching Anything)

Volatile evidence (live C2 sockets, fileless `memfd` binaries, unlinked `/proc/*/exe` targets) disappears the moment you kill a process or reboot.

### 1. Capture a sealed, secret-redacted forensic snapshot

```bash
sudo bash cli/agentwall-panic.sh --snapshot
```

This creates a `0700` timestamped bundle sealed with `SHA256SUMS` containing:
- Listening & established TCP/UDP sockets (`ss -tulnp`, `ss -tnp state established`)
- Secret-redacted process tree (`ps`)
- Fileless/deleted executable check (`/proc/*/exe` + `/etc/ld.so.preload`)
- Persistence checks (recent `/etc/systemd/system` edits, crontabs, SHA-256 fingerprints of `authorized_keys`)
- Kernel `auditd` `agentwall_web_exec` events & recent SSH/sudo logins
- AgentWall health + **SHA-256 hash-chain verification** of `/var/lib/agentwall/audit.jsonl`

### 2. Verify whether local logs were tampered with

```bash
sudo bash cli/agentwall-panic.sh --verify-audit /var/lib/agentwall/audit.jsonl
```

- Exit `0`: hash chain intact.
- Exit `1`: **treat the host as rooted** — jump straight to **Contain & Rebuild** below; do not trust any binary or log on the host.

---

## Minute 5–15: Contain Without Self-Lockout

### 1. Sever public ingress (if active exploitation or RCE is confirmed)

Preview first (dry-run by default):

```bash
sudo bash cli/agentwall-panic.sh --lockdown --services "cloudflared,caddy"
```

Execute (automatically captures a fresh `--snapshot` first, stops only the listed ingress units, and **hard-refuses** to stop `ssh`, `sshd`, `tailscaled`, networking, or `auditd`):

```bash
sudo bash cli/agentwall-panic.sh --lockdown --services "cloudflared,caddy" --apply
```

### 2. Rotate AgentWall control-plane secrets with ZERO downtime

Naive single-step token rotation breaks `forward_auth` in Caddy/Nginx until edge proxies reload. AgentWall supports **dual-token grace rotation** (`AGENTWALL_INTERNAL_TOKEN_PREVIOUS`):

```bash
# Phase 1: mint fresh token + randomized lure prefix, keep previous token active during rollout
sudo bash cli/agentwall-panic.sh --rotate-secrets --apply

# Update Caddy/Nginx/Node with the new AGENTWALL_INTERNAL_TOKEN and AGENTWALL_LURE_PREFIX, reload them, then:

# Phase 2: revoke the previous token immediately
sudo bash cli/agentwall-panic.sh --finalize-rotation --apply
```

*(Pass `--rotate-hmac` during Phase 1 only if `/etc/agentwall/agentwall.env` itself was exposed; rotating HMAC invalidates previously issued decoy honeytokens until new decoys are served.)*

---

## Minute 15–60: Eradicate, Rotate External Secrets & Rebuild

If an attacker achieved arbitrary code execution as a web user (or root), **never "clean" the server in place**. Provision a fresh VPS from scratch, deploy immutable code from git, restore from an encrypted off-site pull backup, and rotate every secret that lived on the compromised host.

### Practical Key-Rotation Matrix

| Layer | Secret / Credential | Safe Rotation Strategy |
| :--- | :--- | :--- |
| **Edge & Tunnel** | Cloudflare Tunnel token, Cloudflare API token | Create new tunnel/token in Cloudflare dashboard -> attach to fresh host -> delete old tunnel/token. |
| **Access & Admin** | Tailscale auth keys, SSH keys, YubiKey FIDO2 | Revoke compromised node in Tailscale admin console; keep a **2nd offline hardware key** registered at all times so losing your primary key never locks you out. |
| **Database & Cache** | Postgres / MySQL / MongoDB / Redis / SQLite credentials | Rotate DB/cache passwords on fresh instance; enforce least-privilege app roles (e.g. Postgres `FORCE ROW LEVEL SECURITY`, MySQL scoped grants, MongoDB `authorization: enabled`, Redis ACL/requirepass, SQLite `0600` file permissions). |
| **Billing & Webhooks** | Stripe / Polar API keys & webhook signing secrets | Roll webhook signing secret with overlap window -> verify server-side product IDs (never client metadata) -> revoke old key. |
| **App Signing & Sessions** | JWT / HMAC / cookie secrets, row-seal keys | Rotate signing secret (invalidates all stolen attacker sessions immediately); re-seal cryptographic integrity rows only after verifying existing seals fail-closed. |
| **Backups** | Asymmetric `age` public/private keypair | Because the VPS only ever holds the **`age` public key** (pull-only off-site backups), a rooted VPS **cannot decrypt historical backups or delete off-site archives**. |

---

## Quarterly Contingency Drill (15 Minutes)

An untested backup or recovery plan fails when you actually need it. Once per quarter:

1. **Test your backup hardware key:** Log into SSH/Tailscale using your **secondary** YubiKey/FIDO2 key.
2. **Test a cold `age` backup restore:** Pull the latest encrypted DB dump onto an isolated local VM/container, decrypt with your offline private key, restore into your database engine (Postgres, MySQL, SQLite, or MongoDB), and verify row counts & access controls.
3. **Run the read-only host audit:** `sudo bash cli/agentwall-audit.sh` (target: `0 high`, `0 warn`).
4. **Verify audit log integrity:** `sudo bash cli/agentwall-panic.sh --verify-audit`.
