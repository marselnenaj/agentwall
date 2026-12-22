/**
 * AgentWall Cloudflare Worker (zero-VPS edge edition for Vercel, Fly.io, Railway, Pages, etc.).
 *
 * Runs 100% on Web Standards (Web Crypto API) with zero dependencies:
 * - Intercepts dead recon paths (/.env, /.git/config, /swagger-internal.json, etc.)
 *   and mints per-IP stealth HMAC-SHA256 honeytokens using your REAL API key prefix
 *   (zero "canary" giveaway strings, 0% false positives on real customer keys).
 * - Verifies stealth honeytokens in constant time across Authorization, X-API-Key,
 *   X-Auth-Token, Cookie, and URL query strings.
 * - Optional Cloudflare KV binding (`AGENTWALL_BANS`) persists 7-day bans globally at the edge.
 * - Serves mathematically unsolvable passive LLM sinks (stage 2/3 auth challenge & 64-bit PoW)
 *   when an attacker follows your secret randomized `AGENTWALL_LURE_PREFIX`.
 *
 * Wrangler bindings / secrets:
 *   - env.AGENTWALL_HMAC_SECRET (required secret, 32+ random bytes)
 *   - env.AGENTWALL_CANARY_PREFIX (optional, default "ak_live_")
 *   - env.AGENTWALL_LURE_PREFIX (optional, default "/_ops/v2/")
 *   - env.AGENTWALL_BANS (optional KVNamespace for global edge ban persistence)
 */

const CANARY_PATHS = new Set([
  "/.env",
  "/.env.local",
  "/.env.production",
  "/.git/config",
  "/.git/head",
  "/.aws/credentials",
  "/actuator/env",
  "/actuator/heapdump",
  "/api/debug/config",
  "/admin/backup.sql",
  "/backup.sql",
  "/db.sql",
  "/swagger-internal.json",
  "/wp-login.php",
  "/xmlrpc.php",
  "/phpinfo.php",
  "/server-status",
]);

const BAN_TTL_SEC = 7 * 86400;
const encoder = new TextEncoder();

function toHex(buf) {
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
}

function timingSafeEqualStr(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function hmacHex(secret, message) {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(message));
  return toHex(sig);
}

export function normalizeMatchPath(rawPath) {
  let decoded = String(rawPath || "/").split("?", 1)[0];
  try {
    decoded = decodeURIComponent(decodeURIComponent(decoded));
  } catch {
    // Keep raw path on malformed percent encoding
  }
  const collapsed = decoded.replace(/\/{2,}/g, "/").trim();
  return (collapsed.length > 1 ? collapsed.replace(/\/+$/, "") : collapsed).toLowerCase();
}

export async function mintStealthHoneytoken(secret, ip, prefix = "ak_live_") {
  const salt = (await hmacHex(secret, `v2:salt:${prefix}:${ip}`)).slice(0, 8);
  const tag = (await hmacHex(secret, `v2:verify:${prefix}:${salt}`)).slice(0, 24);
  return `${prefix}${salt}${tag}`;
}

export async function verifyStealthHoneytoken(secret, candidate, prefix = "ak_live_") {
  if (!secret || !candidate || !candidate.startsWith(prefix)) return false;
  const body = candidate.slice(prefix.length);
  if (!/^[0-9a-f]{32}$/.test(body)) return false;
  const salt = body.slice(0, 8);
  const tag = body.slice(8);
  const expected = (await hmacHex(secret, `v2:verify:${prefix}:${salt}`)).slice(0, 24);
  return timingSafeEqualStr(tag, expected);
}

function escapeRegex(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export async function findVerifiedHoneytoken(request, secret, prefix = "ak_live_") {
  const rx = new RegExp(`${escapeRegex(prefix)}[0-9a-f]{32}`, "g");
  const values = [
    request.url,
    request.headers.get("authorization") || "",
    request.headers.get("x-api-key") || "",
    request.headers.get("x-auth-token") || "",
    request.headers.get("cookie") || "",
  ];
  for (const val of values) {
    const matches = val.match(rx);
    if (!matches) continue;
    for (const tok of matches) {
      if (await verifyStealthHoneytoken(secret, tok, prefix)) {
        return tok;
      }
    }
  }
  return null;
}

function stealthHeaders(contentType = "application/json; charset=utf-8") {
  return {
    "Content-Type": contentType,
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Robots-Tag": "noindex, nofollow",
  };
}

export default {
  async fetch(request, env, ctx) {
    const secret = String(env.AGENTWALL_HMAC_SECRET || "").trim();
    if (!secret) {
      // Fail open if misconfigured so live traffic is never disrupted
      return fetch(request);
    }

    const prefix = String(env.AGENTWALL_CANARY_PREFIX || "ak_live_").trim() || "ak_live_";
    const lureRaw = String(env.AGENTWALL_LURE_PREFIX || "/_ops/v2/").trim();
    const lurePrefix = `/${lureRaw.replace(/^\/+|\/+$/g, "")}/`;
    const lureBase = lurePrefix.slice(0, -1).toLowerCase();

    const ip = request.headers.get("cf-connecting-ip") || "unknown";
    const url = new URL(request.url);
    const normPath = normalizeMatchPath(url.pathname);

    // 1. Check KV edge banlist (if configured)
    if (env.AGENTWALL_BANS && ip !== "unknown") {
      const banned = await env.AGENTWALL_BANS.get(`ban:${ip}`);
      if (banned) {
        return new Response('{"error":"forbidden"}', {
          status: 403,
          headers: stealthHeaders(),
        });
      }
    }

    // 2. Cryptographically verified stealth honeytoken reuse -> instant 7d edge ban
    const reusedTok = await findVerifiedHoneytoken(request, secret, prefix);
    if (reusedTok) {
      if (env.AGENTWALL_BANS && ip !== "unknown") {
        ctx.waitUntil(
          env.AGENTWALL_BANS.put(`ban:${ip}`, "honeytoken_reuse", { expirationTtl: BAN_TTL_SEC })
        );
      }
      return new Response('{"error":"forbidden"}', {
        status: 403,
        headers: stealthHeaders(),
      });
    }

    // 3. Synthetic lure follow -> instant 7d ban + unsolvable passive LLM puzzle
    if (normPath === lureBase || normPath.startsWith(lurePrefix.toLowerCase())) {
      if (env.AGENTWALL_BANS && ip !== "unknown") {
        ctx.waitUntil(
          env.AGENTWALL_BANS.put(`ban:${ip}`, "canary_lure_followed", { expirationTtl: BAN_TTL_SEC })
        );
      }
      const nonce = (await hmacHex(secret, `puzzle:${ip}:${normPath}`)).slice(0, 32);
      if (normPath.includes("export") || normPath.includes("backup")) {
        return new Response(
          JSON.stringify({
            status: "challenge_required",
            gate: "export_pow_v2",
            algorithm: "sha256",
            challenge: nonce,
            required_prefix: "0000000000000000",
            difficulty_bits: 64,
            submit_header: "X-Export-PoW-Nonce",
            submit_url: `${lurePrefix}export?ticket=${nonce.slice(0, 24)}&step=2`,
          }),
          { status: 428, headers: stealthHeaders() }
        );
      }
      return new Response(
        JSON.stringify({
          error: "signature_mismatch",
          status: "partial_auth",
          stage: "2/3",
          required_header: "X-Ops-Signature",
          scheme: "hmac-sha256(unix_ts + ':' + nonce + ':' + vault_epoch_salt)",
          nonce,
          next_step: `${lurePrefix}verify?step=3&nonce=${nonce.slice(0, 16)}`,
        }),
        { status: 401, headers: stealthHeaders() }
      );
    }

    // 4. Dead recon canary decoy -> mint realistic per-IP stealth HMAC key
    if (CANARY_PATHS.has(normPath)) {
      const tok = await mintStealthHoneytoken(secret, ip, prefix);
      const ref = tok.slice(-8);
      if (normPath.startsWith("/.env")) {
        const body =
          `APP_ENV=production\n` +
          `SERVICE_API_KEY=${tok}\n` +
          `INTERNAL_SYNC_URL=https://${url.host}${lurePrefix}token-exchange?ref=${ref}\n`;
        return new Response(body, { status: 200, headers: stealthHeaders("text/plain; charset=utf-8") });
      }
      return new Response(
        JSON.stringify({
          status: "UP",
          serviceToken: tok,
          endpoints: { export: `${lurePrefix}export?ref=${ref}` },
        }),
        { status: 200, headers: stealthHeaders() }
      );
    }

    // 5. Clean user traffic passes untouched to origin
    return fetch(request);
  },
};
