# AgentWall

[![CI](https://github.com/marselnenaj/agentwall/actions/workflows/ci.yml/badge.svg)](https://github.com/marselnenaj/agentwall/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/marselnenaj/agentwall)](https://github.com/marselnenaj/agentwall/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-black.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-16a34a.svg)](#)

**Zero-dependency defensive firewall, stealth HMAC honeytoken engine, distributed anti-recon detector, passive LLM tarpit, host runtime sentinel, and break-glass incident-response CLI for production web apps and APIs.**

Built strictly on Python 3.10+, Node.js 18+, Go stdlib, and Web Crypto API. Works on any VPS (Caddy, Nginx, Traefik/Coolify, Docker) or serverless/PaaS edge (Cloudflare Workers, Next.js/Vercel, Fly.io, Railway) with any database (PostgreSQL, MySQL/MariaDB, SQLite, MongoDB, Redis/Valkey). Zero third-party packages. Zero hack-back.

![AgentWall Defense Architecture](docs/architecture.png)

---

## The Problem

Autonomous offensive AI agents (`ARTEX`, `Hounded`, `CyberStrikeAI`, and custom LLM exploit loops) no longer fire a static wordlist once and leave. They parse JS bundles, extract leaked secrets, rotate proxies, throttle below 60-second rate limits, and chain exploits 24/7.

Most quick fixes recommended online fail in production:

| Common Advice | Why It Fails | How AgentWall Solves It |
| :--- | :--- | :--- |
| Put `sk_canary_...` in `/.env` | Modern LLMs literally read the word `canary` and ignore the key. | **Stealth HMAC-SHA256 honeytokens** using your *real* key prefix (e.g. `ak_live_...`). Indistinguishable to LLMs; 0.000% false positives on real customer keys. |
| Only block `/.env` & `/wp-login.php` | Gen-2/Gen-3 agents skip obvious traps and probe real routes slowly or across proxy pools. | **Multi-window + distributed `/24` & `/48` behavioral bans** (60s fast entropy, 10-min slow-and-low, auth bursts, exploit scoring) with per-IP/hour HMAC jitter. |
| Active "hack-back" honeypots | Executing code on or probing third-party hosts introduces severe operational and abuse risks. | **Strictly passive defense**: hard-capped 48-slot tarpit with **3 mathematically unsolvable LLM puzzles** (fake `stage 2/3` HMAC challenge, 64-bit PoW sink, infinite OpenAPI labyrinth) drains attacker tokens & CPU without self-DoS or outbound retaliation. |
| Embed prompt injections in live HTML | Breaks SEO, AI search crawlers, accessibility, and legitimate assistants. | **Zero prompt injection.** Benign crawlers are protected via `robots.txt` + `X-Robots-Tag: noindex, nofollow`. |
| Naive single-step token rotation at 3 AM | Breaks Caddy/Nginx `forward_auth` and takes down your own live app during an incident. | **Dual-token zero-downtime rotation** (`AGENTWALL_INTERNAL_TOKEN_PREVIOUS`) + sealed forensic snapshots + anti-self-lockout ingress lockdown. |

---

## 60-Second Quickstart

### 1. Run the 5-second read-only VPS self-audit (multi-stack)

Inspect open public TCP ports, firewall policy, SSH hardening, Docker `0.0.0.0` UFW-bypass ports, systemd sandboxing scores, world-readable `.env` / SQLite files, database hardening (auto-detects PostgreSQL, MySQL/MariaDB, Redis/Valkey, MongoDB, SQLite), and kernel `auditd` without changing anything on your host:

```bash
bash cli/agentwall-audit.sh
# Machine-readable JSON for CI or monitoring:
bash cli/agentwall-audit.sh --json
```

### 2. Install the hardened systemd daemon + 60s host sentinel

Preview every step first without touching the host:

```bash
DRY_RUN=1 bash deploy/install.sh
```

Install for real (auto-generates unique 256-bit secrets, a per-host randomized lure prefix, threshold jitter, and `<= 1.5 OK` systemd sandboxing):

```bash
sudo bash deploy/install.sh
curl -s http://127.0.0.1:8899/health
systemd-analyze security agentwall.service
```

Or run via read-only, capability-dropped, loopback-only Docker Compose:

```bash
mkdir -p ./state && sudo chown 65532:65532 ./state && chmod 700 ./state
docker compose -f deploy/docker-compose.yml up -d
```

### 3. Wire your edge proxy, serverless edge, or app framework

| Stack / Target | Drop-In File | Best For |
| :--- | :--- | :--- |
| **Caddy v2** | [integrations/caddy/Caddyfile.snippet](integrations/caddy/Caddyfile.snippet) | VPS behind **Cloudflare Tunnel** (`CF-Connecting-IP`) or Direct Origin (`{remote_host}`). |
| **Nginx** | [integrations/nginx/agentwall.conf](integrations/nginx/agentwall.conf) | Classic Linux VPS (`auth_request` + `ngx_http_realip_module` guidance). |
| **Traefik v3** | [integrations/traefik/agentwall.yml](integrations/traefik/agentwall.yml) | **Docker, Coolify, Dokploy** (`ForwardAuth` + high-priority canary router). |
| **Cloudflare Worker** | [integrations/cloudflare-worker/worker.mjs](integrations/cloudflare-worker/worker.mjs) | **Zero-VPS / Serverless** (Vercel, Fly.io, Railway, Pages) using Web Crypto + optional KV edge bans. |
| **Next.js Edge** | [integrations/nextjs/middleware.ts](integrations/nextjs/middleware.ts) | Drop-in `middleware.ts` for Next.js apps (Web Crypto API, zero deps). |
| **Node.js 18+** | [integrations/node/agentwall-client.mjs](integrations/node/agentwall-client.mjs) | Express, Fastify, or native `node:http` (`< 0.01 ms` RAM ban Map + HMAC verify). |
| **Python ASGI** | [integrations/python/agentwall_middleware.py](integrations/python/agentwall_middleware.py) | **FastAPI, Starlette, Quart, Django ASGI** (stdlib only, `< 0.01 ms` RAM ban check). |
| **Go `net/http`** | [integrations/go/agentwall.go](integrations/go/agentwall.go) | Go APIs & microservices (single stdlib package, zero deps). |
| **Crawlers** | [integrations/robots.txt.snippet](integrations/robots.txt.snippet) | Protects Googlebot, Bingbot, GPTBot, OAI-SearchBot, and PerplexityBot from decoy paths. |
| **Kernel `auditd`** | [deploy/auditd-web-uids.rules.sh](deploy/auditd-web-uids.rules.sh) | Alerts when web/DB UIDs spawn `bash`, `sh`, `curl`, `wget`, `nc`, or `ssh`. |

```bash
# Example: generate kernel auditd execve rules for web service UIDs
bash deploy/auditd-web-uids.rules.sh --users www-data,caddy --output /etc/audit/rules.d/99-agentwall-web-exec.rules
sudo augenrules --load
```

---

## Core Capabilities

### 1. Anti-Honeypot-Detection Stealth HMAC Honeytokens
- **Defeats automated honeypot classifiers (`AGENTWALL_CANARY_PROFILE=sparse`):** Modern offensive agents flag "kitchen-sink" honeypots that simultaneously return `200 OK` on `/.env`, `/.git/config`, `/backup.sql`, `/actuator/env`, and `/wp-login.php`. AgentWall's `sparse` (default in `install.sh`) and stack-specific profiles (`node`, `python`, `go`, `java`, `php`, `ops`) deterministically expose **at most one realistic artifact family per host** via HKDF-derived HMAC while returning realistic `404 Not Found` on all other dead paths (and still feeding those `404` probes into behavioral recon!).
- Path matching normalizes case, double-slash (`//.env`), and double URL-encoding (`/%252eenv`) bypasses.
- Mints per-IP keys formatted as `<prefix><8-hex-salt><24-hex-hmac>` (32 hex characters, zero `canary` text). You can match your **exact real production API key prefix** (`AGENTWALL_CANARY_PREFIX`). Real customer keys fail the constant-time `HMAC-SHA256` check (**0.000% false positives**).
- Scans URLs, `Authorization`, `Proxy-Authorization`, `X-API-Key`, `X-Auth-Token`, `Cookie`, and `Referer`.
- Reusing a verified honeytoken or following your randomized secret `AGENTWALL_LURE_PREFIX` triggers an instant **7-day ban**, an `URGENT` alert, and **automatic banning of the original harvesting IP even after proxy rotation**.

### 2. Multi-Window, Multi-Stage Kill-Chain & Distributed Behavioral Engine
- **Multi-stage kill-chain correlator (10-minute window):** Catches careful autonomous agents that stay below every individual rate limit by correlating independent stages from the same IP (`>= 5` distinct error paths + `>= 3` auth failures + `>= 1` exploit probe, OR offensive agent UA + active probe, OR exploit + sensitive canary probe -> 24h ban).
- **Canary sweep ban:** Probing `>= 4` distinct dead canary paths (`/.env`, `/.git/config`, `/backup.sql`, etc.) within 10 minutes -> 24h ban even if the attacker never reuses a minted token.
- **Offensive autonomous agent UA intelligence:** Detects unambiguous offensive wire User-Agents (`artex-enrich/`, `norma/`, `nuclei`, `sqlmap`, `ffuf`, `nikto`, etc.) with burst bans on exclusive autonomous probers (and optional 1st-hit blocking via `AGENTWALL_BLOCK_KNOWN_AGENT_UAS=1`), while never flagging normal browsers, `curl`, standard SDKs, or legitimate crawlers.
- **Multi-host enrichment fan-out:** Probing `>= 12` distinct `Host` targets with recon errors from one IP within 10 minutes -> 12h ban.
- **Fast 60s & slow-and-low 10-minute error entropy:** `>= 15` distinct `400/401/403/404/405` paths in 60s or `>= 40` in 600s -> 24h ban.
- **Distributed `/24` & `/48` proxy-pool recon:** `>= 40` distinct error paths across `>= 4` IPs in the same subnet in `60s` -> 6h ban across participating IPs.
- **Auth bruteforce burst:** `>= 25` `401/403` hits in `60s` -> 6h ban.
- **URL & header exploit scoring:** Path traversal, SQLi, SSTI (`{{7*7}}`, `__class__.__mro__`), Log4Shell (`${jndi:`), cloud IMDS SSRF (`169.254.169.254`, `metadata.google.internal`), XXE, command injection, and suspicious methods (`TRACE`/`PROPFIND`/`CONNECT`) across both request targets and bounded headers (`User-Agent`, `Referer`, `Origin`, `X-Api-Version`) -> 2 hits -> 24h ban.
- **Explainable `signals[]` + `policy_version`:** Every ban decision records machine-readable signal attribution in the SHA-256 hash-chained `audit.jsonl` (while external clients still see only a stealth `403 {"error":"forbidden"}`).
- **Anti-threshold-probing jitter:** Deterministic per-IP/hour HMAC offset (`AGENTWALL_THRESHOLD_JITTER=3`) prevents attackers from mapping exact cutoffs.

### 3. Mathematically Unsolvable Passive LLM Tarpit (Zero Self-DoS)
Instead of prompt injections or active hack-back code, trapped agents hitting `/trap/*` or your randomized `AGENTWALL_LURE_PREFIX` are deterministically routed across **3 realistic, mathematically unsolvable sinks** (capped at `MAX_TARPIT_SLOTS=48`, instant `429` above cap, ~5s max stream duration, `X-Robots-Tag: noindex, nofollow`):
- **Unsolvable Auth-Stage Challenge (`401`):** Returns a realistic `"stage": "2/3"` `"signature_mismatch"` response referencing a nonexistent `vault_epoch_salt`, keeping autonomous exploit loops burning tokens trying to complete the handshake (0.01 ms CPU on your server).
- **Unsolvable 64-Bit Proof-of-Work Gate (`428`):** Demands a `sha256(challenge + ':' + nonce_hex)` preimage with 16 leading hex zeros ($2^{64}$ expected hashes) before an imaginary export endpoint, draining attacker container CPU.
- **Infinite OpenAPI & Vault-Shard Labyrinth (`200`):** Deterministic chunked OpenAPI 3.1 pagination (`has_more: true`, endless `next_cursor` & interlocking links back into the auth & PoW gates).

### 4. Stealth Edge, Hardened Loopback Server & Zero-TOCTOU Alerting
- **O(1) in-RAM hot ban cache** (`< 0.05 ms` check latency, capped at `MAX_ACTIVE_BANS=50000` against botnet OOM) backed by SQLite WAL.
- **100% stealth responses:** Banned clients receive a plain `403 Forbidden` (`{"error":"forbidden"}`) with zero AgentWall headers.
- **Anti-smuggling & anti-slowloris HTTP parser:** Rejects `Transfer-Encoding`, duplicate `Content-Length`, and control bytes; bounds concurrent connections (`MAX_CONNECTIONS=256`) and passive tarpit slots (`MAX_TARPIT_SLOTS=48`).
- **Tamper-evident audit log:** Optional SHA-256 hash-chained `audit.jsonl`, verifiable with `python3 -m agentwall.daemon --verify-audit <path>`.
- **Zero-TOCTOU DNS-pinned HTTPS alerting:** Outbound channels (`ntfy`, Discord/Slack webhooks, Cloudflare WAF Custom IP List sync) resolve DNS **once**, reject loopback/RFC1918/link-local (`169.254.169.254`)/CGNAT/Tailscale ranges, and connect the TLS 1.2+ socket directly to the **pinned validated IP** with strict SNI & certificate hostname verification and zero redirects.

---

## Incident Response, Forensics & Zero-Downtime Rotation

AgentWall includes a dry-run-first break-glass CLI ([cli/agentwall-panic.sh](cli/agentwall-panic.sh)) and a 5/15/60-minute operational runbook ([docs/INCIDENT_RESPONSE.md](docs/INCIDENT_RESPONSE.md)):

```bash
# 1. Capture a sealed (SHA256SUMS), secret-redacted forensic snapshot BEFORE stopping anything
#    (sockets, redacted ps, deleted/fileless /proc/*/exe, ld.so.preload, cron/systemd, auditd, audit chain)
sudo bash cli/agentwall-panic.sh --snapshot

# 2. Verify whether the tamper-evident audit.jsonl SHA-256 hash chain is intact
sudo bash cli/agentwall-panic.sh --verify-audit

# 3. Zero-downtime dual-token secret rotation (keeps previous token active as grace while proxies reload)
sudo bash cli/agentwall-panic.sh --rotate-secrets --apply
# Reload Caddy/Nginx/Node with the new token & lure prefix, then revoke the grace token immediately:
sudo bash cli/agentwall-panic.sh --finalize-rotation --apply

# 4. Emergency public-ingress lockdown (snapshots first; hard-refuses to stop SSH, Tailscale, or auditd)
sudo bash cli/agentwall-panic.sh --lockdown --services "cloudflared,caddy" --apply
```

---

## Key Configuration Reference (`/etc/agentwall/agentwall.env`)

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `AGENTWALL_INTERNAL_TOKEN` | *(required)* | Shared token for `/internal/*` (and `/trap/*` when `AGENTWALL_TRAP_REQUIRE_TOKEN=1`). |
| `AGENTWALL_INTERNAL_TOKEN_PREVIOUS` | *(empty)* | Optional grace token accepted during zero-downtime rotation. |
| `AGENTWALL_HMAC_SECRET` | *(auto-generated)* | 256-bit key signing stealth honeytokens and jitter offsets. |
| `AGENTWALL_CANARY_PREFIX` | `ak_live_` | Primary stealth honeytoken prefix (set to match your real production key format). |
| `AGENTWALL_CANARY_SECONDARY_PREFIX` | `sk_live_` | Secondary stealth honeytoken prefix for multi-key decoys. |
| `AGENTWALL_CANARY_PROFILE` | `all` (`sparse` via installer) | Anti-honeypot-detection decoy profile (`sparse`, `node`, `python`, `go`, `java`, `php`, `ops`, `all`). |
| `AGENTWALL_BLOCK_KNOWN_AGENT_UAS` | `0` | Set `1` to ban unambiguous offensive scanner/agent UAs on 1st hit (default requires burst or multi-stage corroboration). |
| `AGENTWALL_LURE_PREFIX` | `/_ops/v2/` | Randomized per-host lure path generated by `install.sh` (never add to `robots.txt`). |
| `AGENTWALL_LURE_PREFIX_PREVIOUS` | *(empty)* | Previous lure path kept active during zero-downtime rotation until `--finalize-rotation`. |
| `AGENTWALL_CLIENT_IP_HEADER` | `x-agentwall-client-ip` | Strict single client-IP header trusted from loopback/proxy peers (or `auto` for legacy multi-header fallback). |
| `AGENTWALL_THRESHOLD_JITTER` | `0` (`3` via installer) | Per-IP/hour HMAC threshold jitter to defeat boundary probing. |
| `AGENTWALL_AUDIT_LOG` | *(optional)* | Path to SHA-256 hash-chained JSONL audit log. |
| `AGENTWALL_NTFY_URL` / `AGENTWALL_WEBHOOK_URL` | *(optional)* | Zero-TOCTOU DNS-pinned HTTPS alert targets. |
| `AGENTWALL_NTFY_EXEC` | *(optional)* | Absolute path to a root-owned custom E2E alert bridge (`shell=False`, sanitized `PATH`, JSON on stdin). |
| `AGENTWALL_CF_API_TOKEN` / `_ACCOUNT_ID` / `_LIST_ID` | *(optional)* | Sync banned public IPs directly to a Cloudflare WAF Custom IP List. |

> **Note on systemd egress:** `deploy/agentwall.service` enforces `IPAddressDeny=any` and `IPAddressAllow=localhost` via cgroup v2 eBPF (which applies to child processes such as `AGENTWALL_NTFY_EXEC` too). To enable direct HTTPS outbound alerts, Cloudflare WAF sync, or an `AGENTWALL_NTFY_EXEC` script that opens remote sockets, add a systemd drop-in overriding `IPAddressAllow=` (or route `AGENTWALL_NTFY_EXEC` through a local loopback/Unix-socket relay). Host sentinel alerts are configured separately in `/etc/agentwall/sentinel.env`.

---

## Design Principles & Safety Boundaries

- **No security through obscurity:** Real boundaries (zero open public ports, Cloudflare Tunnel, Tailscale + hardware-key SSH, least-privilege DB isolation, `systemd` sandboxing, `auditd`, pull-only `age` backups) hold even if an attacker reads every line of this repository. For deception, `deploy/install.sh` generates unique per-host HMAC secrets, a randomized lure path, and threshold jitter so no two deployments share identical traps.
- **Strictly passive defense:** Zero hack-back, zero active probing of attacker hosts, and zero prompt injection on live application pages.
- **Zero self-lockout:** Loopback (`127.0.0.0/8`, `::1`), RFC1918 subnets, Tailscale CGNAT (`100.64.0.0/10`), and Tailscale IPv6 ULA (`fd7a:115c:a1e0::/48`) are never banned by default.

## Verification

```bash
python3 -W error -m unittest discover -s tests -v
python3 -W error -m agentwall.selftest
node --test tests/test_node_client.mjs tests/test_cloudflare_worker.mjs
(cd integrations/go && go test -v ./...)
bash -n cli/*.sh deploy/*.sh
DRY_RUN=1 bash deploy/install.sh
```

## License

MIT License. Copyright (c) 2026 Marsel Nenaj (`@0xMarsel`). See [LICENSE](LICENSE).
