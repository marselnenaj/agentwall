# Security Policy

## Scope & Defensive Design

AgentWall is strictly a **passive defensive security framework**. By design:

- **Loopback-only by default:** Binds strictly to `127.0.0.1` and refuses non-loopback binds unless explicitly opted in.
- **Fail-closed control plane:** All `/internal/*` endpoints (and `/trap/*` when `AGENTWALL_TRAP_REQUIRE_TOKEN=1`) require constant-time authenticated tokens (`hmac.compare_digest`).
- **Stealth self-verifying honeytokens:** Tokens contain zero `"canary"` giveaway strings and are verified via constant-time `HMAC-SHA256`, yielding 0% false positives even when sharing your real production key prefix.
- **Zero-TOCTOU DNS-pinned SSRF protection:** All outbound alert channels enforce HTTPS-only (TLS 1.2+ with strict cert & hostname validation), single DNS resolution blocking loopback/RFC1918/link-local (`169.254.0.0/16`)/CGNAT (`100.64.0.0/10`)/Tailscale ULA, direct socket connection to the pinned validated IP, and zero redirects.
- **Anti-smuggling & self-DoS immunity:** Rejects `Transfer-Encoding` and duplicate `Content-Length` headers, bounds concurrent connections (`MAX_CONNECTIONS=256`) and passive tarpit slots (`MAX_TARPIT_SLOTS=48`), and caps stream durations (~5s).
- **Tamper-evident audit trail:** Optional SHA-256 hash-chained JSONL audit log detects post-compromise modification.
- **Zero hack-back & zero prompt injection:** Strictly passive defense; AgentWall never probes, scans, or sends active payloads to attacker infrastructure.

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Reporting a Vulnerability

If you discover a security vulnerability in AgentWall (authentication bypass, SSRF/DNS-rebinding bypass, HTTP parser flaw, or self-DoS vector):

1. **Do not** open a public GitHub issue with exploit details.
2. Report it privately via GitHub Security Advisories on `marselnenaj/agentwall` or contact Marsel Nenaj (`@0xMarsel`) directly.
3. Include reproduction steps, affected files/versions, and impact assessment.

You can expect an initial acknowledgment within 72 hours and a coordinated fix timeline based on severity.
