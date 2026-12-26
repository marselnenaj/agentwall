/**
 * AgentWall Cloudflare Worker (zero-VPS edge edition for Vercel, Fly.io, Railway, Pages, etc.).
 *
 * Security invariants (Web Standards / Web Crypto API only, zero dependencies):
 * - Caches imported CryptoKey per secret & caps candidate HMAC verifications (defeats Edge CPU 1102 DoS)
 * - Strict lurePrefix validation (prevents AGENTWALL_LURE_PREFIX="/" homepage self-DoS)
 * - Cross-site passive subresource guard (Sec-Fetch-Site/Dest prevents <img src=...> ban weaponization)
 * - Protected IP check + in-isolate KV write debounce (protects KV write quota & prevents self-lockout)
 * - Stealth self-verifying HMAC-SHA256 honeytokens with 0% false positives on real production keys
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

// Anti-honeypot-detection profiles: at most ONE sensitive artifact family per host.
export const CANARY_PROFILES = {
  all: CANARY_PATHS,
  node: new Set(["/.env", "/swagger-internal.json", "/api/debug/config"]),
  python: new Set(["/.env", "/swagger-internal.json", "/api/debug/config"]),
  go: new Set(["/.env", "/swagger-internal.json", "/api/debug/config"]),
  java: new Set(["/actuator/env", "/actuator/heapdump", "/swagger-internal.json"]),
  php: new Set(["/.env", "/wp-login.php", "/xmlrpc.php", "/phpinfo.php"]),
  ops: new Set(["/swagger-internal.json", "/api/debug/config"]),
};

const SPARSE_CANARY_BUNDLES = [
  new Set(["/.env", "/swagger-internal.json"]),
  new Set(["/.git/head", "/.git/config", "/swagger-internal.json"]),
  new Set(["/backup.sql", "/api/debug/config"]),
  new Set(["/api/debug/config", "/swagger-internal.json", "/actuator/env"]),
];

function normalizeHostKey(rawHost) {
  let h = String(rawHost || "").trim().toLowerCase().slice(0, 128);
  if (!h) return "";
  if (h.startsWith("[")) {
    const end = h.indexOf("]");
    h = end !== -1 ? h.slice(1, end) : h;
  } else if (h.includes(":")) {
    h = h.split(":", 1)[0];
  }
  return h.replace(/[^a-z0-9._-]/g, "").slice(0, 128);
}

async function hkdfSha256Raw(ikmStr, infoStr) {
  const zeroSaltKey = await crypto.subtle.importKey(
    "raw",
    new Uint8Array(32),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const prk = await crypto.subtle.sign("HMAC", zeroSaltKey, encoder.encode(ikmStr));
  const prkKey = await crypto.subtle.importKey(
    "raw",
    prk,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const infoBytes = encoder.encode(infoStr);
  const msg = new Uint8Array(infoBytes.length + 1);
  msg.set(infoBytes, 0);
  msg[infoBytes.length] = 1;
  return new Uint8Array(await crypto.subtle.sign("HMAC", prkKey, msg));
}

const _decoyKeyCache = new Map();

async function getDecoySelectKey(secret) {
  let key = _decoyKeyCache.get(secret);
  if (!key) {
    if (_decoyKeyCache.size > 16) _decoyKeyCache.clear();
    const raw = await hkdfSha256Raw(secret, "agentwall:v3:decoy-select");
    key = await crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    _decoyKeyCache.set(secret, key);
  }
  return key;
}

export async function getActiveDecoyPaths(secret, profileRaw, hostname) {
  const prof = String(profileRaw || "sparse").trim().toLowerCase() || "sparse";
  if (prof === "sparse") {
    const hostKey = normalizeHostKey(hostname) || "default";
    const dk = await getDecoySelectKey(secret);
    const sig = new Uint8Array(
      await crypto.subtle.sign("HMAC", dk, encoder.encode(`decoy-bundle:${hostKey}`))
    );
    const idx = sig[0] % SPARSE_CANARY_BUNDLES.length;
    return SPARSE_CANARY_BUNDLES[idx];
  }
  return CANARY_PROFILES[prof] || CANARY_PROFILES.all;
}

const DEFAULT_LURE_PREFIX = "/_ops/v2/";
const DEFAULT_CANARY_PREFIX = "ak_live_";
const DEFAULT_CANARY_SECONDARY_PREFIX = "sk_live_";
const BAN_TTL_SEC = 7 * 86400;
const PER_VALUE_TOKEN_CANDIDATES = 8;
const MAX_TOKEN_CANDIDATES_TOTAL = 64;
const MAX_TOKEN_SCAN_BYTES = 4096;
const encoder = new TextEncoder();

const _NON_BROWSER_UA_TOKENS = [
  "artex-enrich/",
  "norma/",
  "cyberstrike",
  "sqlmap",
  "nuclei",
  "nikto",
  "ffuf",
  "curl/",
  "wget/",
  "python-requests",
  "python-urllib",
  "python/",
  "go-http-client",
  "httpx",
  "aiohttp",
  "okhttp",
  "axios/",
  "undici",
  "node-fetch",
];
const _CORS_SIMPLE_CTS = new Set(["", "text/plain", "application/x-www-form-urlencoded", "multipart/form-data"]);
const _CORS_POST_DESTS = new Set(["", "empty", "document", "iframe", "frame"]);

// Per-isolate caches (CryptoKey avoids re-importing HMAC key per candidate; recentKvBans debounces KV writes)
const _keyCache = new Map();
const _recentKvBans = new Map();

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

async function getCryptoKey(secret) {
  let key = _keyCache.get(secret);
  if (!key) {
    if (_keyCache.size > 16) _keyCache.clear();
    key = await crypto.subtle.importKey(
      "raw",
      encoder.encode(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"]
    );
    _keyCache.set(secret, key);
  }
  return key;
}

async function hmacHex(secret, message) {
  const key = await getCryptoKey(secret);
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(message));
  return toHex(sig);
}

export function normalizeLurePrefix(raw) {
  const cleaned = `/${String(raw || DEFAULT_LURE_PREFIX).trim().replace(/^\/+|\/+$/g, "")}/`.replace(/\/{2,}/g, "/");
  if (!/^\/[A-Za-z0-9/_-]{2,64}\/$/.test(cleaned) || cleaned.includes("..")) {
    return DEFAULT_LURE_PREFIX;
  }
  return cleaned;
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

export function normalizeIp(raw) {
  let s = String(raw || "").trim();
  if (!s) return "";
  if (s.startsWith("[") && s.endsWith("]")) s = s.slice(1, -1);
  const pct = s.indexOf("%");
  if (pct !== -1) s = s.slice(0, pct);
  if (s.toLowerCase().startsWith("::ffff:") && /^\d{1,3}(?:\.\d{1,3}){3}$/.test(s.slice(7))) {
    return s.slice(7);
  }
  if (s.includes(":")) {
    try {
      const canon = new URL(`http://[${s}]`).hostname.slice(1, -1).toLowerCase();
      const mappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(canon);
      if (mappedHex) {
        const hi = parseInt(mappedHex[1], 16);
        const lo = parseInt(mappedHex[2], 16);
        return `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
      }
      return canon;
    } catch {
      return s.toLowerCase();
    }
  }
  return s.toLowerCase();
}

export function isProtectedIp(raw) {
  const ip = normalizeIp(raw);
  if (!ip || ip === "unknown" || ip === "::1" || ip === "::") return true;
  if (
    ip.startsWith("0.") ||
    ip.startsWith("127.") ||
    ip.startsWith("10.") ||
    ip.startsWith("192.168.") ||
    ip.startsWith("169.254.")
  ) {
    return true;
  }
  if (/^172\.(1[6-9]|2\d|3[01])\./.test(ip)) return true;
  if (/^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(ip)) return true;
  if (/^fe[89ab][0-9a-f]:/.test(ip) || ip.startsWith("fc") || ip.startsWith("fd")) return true;
  return false;
}

function isBrowserCrossSite(request) {
  const m = String(request.method || "GET").toUpperCase();
  if (m !== "GET" && m !== "HEAD" && m !== "POST") return false;
  const site = (request.headers.get("sec-fetch-site") || "").trim().toLowerCase();
  if (site !== "cross-site") return false;
  const ua = (request.headers.get("user-agent") || "").trim().toLowerCase();
  if (_NON_BROWSER_UA_TOKENS.some((t) => ua.includes(t))) return false;
  const dest = (request.headers.get("sec-fetch-dest") || "").trim().toLowerCase();
  const mode = (request.headers.get("sec-fetch-mode") || "").trim().toLowerCase();
  if (!dest && !mode) return false;
  if (m === "POST") {
    if (!_CORS_POST_DESTS.has(dest)) return false;
    const ct = (request.headers.get("content-type") || "").split(";", 1)[0].trim().toLowerCase();
    if (ct && !_CORS_SIMPLE_CTS.has(ct)) return false;
  }
  return true;
}

export async function mintStealthHoneytoken(secret, ip, prefix = "ak_live_", context = "") {
  const saltInput = context ? `v2:salt:${prefix}:${ip}:${context}` : `v2:salt:${prefix}:${ip}`;
  const salt = (await hmacHex(secret, saltInput)).slice(0, 8);
  const tag = (await hmacHex(secret, `v2:verify:${prefix}:${salt}`)).slice(0, 24);
  return `${prefix}${salt}${tag}`;
}

export async function verifyStealthHoneytoken(secret, candidate, prefixesOrPrefix = "ak_live_") {
  if (!secret || !candidate) return false;
  const prefixes = Array.isArray(prefixesOrPrefix) ? prefixesOrPrefix : [prefixesOrPrefix];
  for (const prefix of prefixes) {
    if (!prefix || !candidate.startsWith(prefix)) continue;
    const body = candidate.slice(prefix.length);
    if (!/^[0-9a-f]{32}$/.test(body)) continue;
    const salt = body.slice(0, 8);
    const tag = body.slice(8);
    const expected = (await hmacHex(secret, `v2:verify:${prefix}:${salt}`)).slice(0, 24);
    if (timingSafeEqualStr(tag, expected)) return true;
  }
  return false;
}

function escapeRegex(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function _expandScanStrings(rawVal) {
  const bounded = rawVal.slice(0, MAX_TOKEN_SCAN_BYTES);
  const out = [bounded];
  if (bounded.includes("%")) {
    try {
      out.push(decodeURIComponent(bounded.replace(/\+/g, " ")));
    } catch {
      // ignore malformed %
    }
  }
  const trimmed = bounded.trimStart();
  if (trimmed.toLowerCase().startsWith("basic ")) {
    try {
      const dec = atob(trimmed.slice(6).trim().slice(0, 256));
      if (dec) out.push(dec);
    } catch {
      // ignore invalid base64
    }
  }
  return out;
}

async function _scanWorkerValues(values, rx, secret, prefixes) {
  const seen = new Set();
  let totalChecked = 0;
  for (const val of values) {
    if (!val) continue;
    let perValChecked = 0;
    for (const text of _expandScanStrings(val)) {
      const matches = text.match(rx);
      if (!matches) continue;
      for (const tok of matches) {
        if (seen.has(tok)) continue;
        seen.add(tok);
        if (perValChecked >= PER_VALUE_TOKEN_CANDIDATES || totalChecked >= MAX_TOKEN_CANDIDATES_TOTAL) {
          break;
        }
        perValChecked += 1;
        totalChecked += 1;
        if (await verifyStealthHoneytoken(secret, tok, prefixes)) {
          return tok;
        }
      }
      if (perValChecked >= PER_VALUE_TOKEN_CANDIDATES || totalChecked >= MAX_TOKEN_CANDIDATES_TOTAL) {
        break;
      }
    }
  }
  return null;
}

export async function findVerifiedHoneytoken(request, secret, prefixesOrPrefix = [DEFAULT_CANARY_PREFIX, DEFAULT_CANARY_SECONDARY_PREFIX]) {
  const rawList = Array.isArray(prefixesOrPrefix) ? prefixesOrPrefix : [prefixesOrPrefix];
  const prefixes = [...new Set(rawList.filter(Boolean))].sort((a, b) => b.length - a.length);
  if (!prefixes.length) return null;
  const rx = new RegExp(`(?<![A-Za-z0-9_])(?:${prefixes.map(escapeRegex).join("|")})[0-9a-f]{32}(?![0-9a-fA-F])`, "g");
  // Unforgeable auth headers FIRST with per-header candidate budgets
  const authHeaderValues = [
    request.headers.get("authorization") || "",
    request.headers.get("proxy-authorization") || "",
    request.headers.get("x-api-key") || "",
    request.headers.get("x-auth-token") || "",
  ];
  const authTok = await _scanWorkerValues(authHeaderValues, rx, secret, prefixes);
  if (authTok) return { token: authTok, viaHeader: true };

  const urlValues = [
    request.url || "",
    request.headers.get("cookie") || "",
    request.headers.get("referer") || "",
  ];
  const urlTok = await _scanWorkerValues(urlValues, rx, secret, prefixes);
  if (urlTok) return { token: urlTok, viaHeader: false };
  return null;
}

function writeKvBanDebounced(env, ctx, ip, reason) {
  if (!env.AGENTWALL_BANS || isProtectedIp(ip)) return;
  const now = Date.now();
  const prev = _recentKvBans.get(ip);
  if (prev && now - prev < 60_000) return;
  if (_recentKvBans.size > 4096) _recentKvBans.clear();
  _recentKvBans.set(ip, now);
  ctx.waitUntil(
    env.AGENTWALL_BANS.put(`ban:${ip}`, reason, { expirationTtl: BAN_TTL_SEC })
  );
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
      return fetch(request);
    }

    const prefix = String(env.AGENTWALL_CANARY_PREFIX || DEFAULT_CANARY_PREFIX).trim() || DEFAULT_CANARY_PREFIX;
    const secondaryPrefix =
      String(env.AGENTWALL_CANARY_SECONDARY_PREFIX || DEFAULT_CANARY_SECONDARY_PREFIX).trim() ||
      DEFAULT_CANARY_SECONDARY_PREFIX;
    const prefixes = [...new Set([prefix, secondaryPrefix])];
    const lurePrefix = normalizeLurePrefix(env.AGENTWALL_LURE_PREFIX);
    const lureBase = lurePrefix.slice(0, -1).toLowerCase();

    const ip = normalizeIp(request.headers.get("cf-connecting-ip") || "") || "unknown";
    const url = new URL(request.url);
    const normPath = normalizeMatchPath(url.pathname);
    const crossSite = isBrowserCrossSite(request);

    // 1. Check KV edge banlist (if configured & IP is not protected)
    if (env.AGENTWALL_BANS && !isProtectedIp(ip)) {
      const banned = await env.AGENTWALL_BANS.get(`ban:${ip}`);
      if (banned) {
        return new Response('{"error":"forbidden"}', {
          status: 403,
          headers: stealthHeaders(),
        });
      }
    }

    // 2. Cryptographically verified stealth honeytoken reuse (primary + secondary prefix) -> instant 7d edge ban
    const reused = await findVerifiedHoneytoken(request, secret, prefixes);
    if (reused) {
      if (!crossSite || reused.viaHeader) {
        writeKvBanDebounced(env, ctx, ip, "honeytoken_reuse");
      }
      return new Response('{"error":"forbidden"}', {
        status: 403,
        headers: stealthHeaders(),
      });
    }

    // 3. Synthetic lure follow -> instant 7d ban (unless cross-site browser GET/HEAD/simple-POST) + unsolvable puzzle
    if (normPath === lureBase || normPath.startsWith(lurePrefix.toLowerCase())) {
      if (crossSite) {
        return new Response('{"error":"forbidden"}', {
          status: 403,
          headers: stealthHeaders(),
        });
      }
      writeKvBanDebounced(env, ctx, ip, "canary_lure_followed");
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

    // 4. Dead recon canary decoy -> respect anti-honeypot-detection profile (default: sparse)
    if (CANARY_PATHS.has(normPath)) {
      const activeDecoys = await getActiveDecoyPaths(secret, env.AGENTWALL_CANARY_PROFILE, url.hostname);
      if (!activeDecoys.has(normPath)) {
        if (String(env.AGENTWALL_PASSTHROUGH_INACTIVE || "") === "1") {
          return fetch(request);
        }
        return new Response("Not Found\n", {
          status: 404,
          headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" },
        });
      }
      if (normPath === "/.git/head") {
        return new Response("ref: refs/heads/main\n", {
          status: 200,
          headers: stealthHeaders("text/plain; charset=utf-8"),
        });
      }
      const tok = await mintStealthHoneytoken(secret, ip, prefix, normPath);
      const secTok = await mintStealthHoneytoken(secret, ip, secondaryPrefix, normPath);
      const ref = tok.slice(-8);
      if (normPath.startsWith("/.env")) {
        const body =
          `APP_ENV=production\n` +
          `SERVICE_API_KEY=${tok}\n` +
          `BILLING_SECRET_KEY=${secTok}\n` +
          `INTERNAL_SYNC_URL=https://${url.host}${lurePrefix}token-exchange?ref=${ref}\n`;
        return new Response(body, { status: 200, headers: stealthHeaders("text/plain; charset=utf-8") });
      }
      if (normPath === "/.git/config") {
        const body =
          "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n" +
          `[remote "origin"]\n\turl = https://deploy:${tok}@${url.host}${lurePrefix}repo.git\n`;
        return new Response(body, { status: 200, headers: stealthHeaders("text/plain; charset=utf-8") });
      }
      if (normPath === "/.aws/credentials") {
        const body = `[default]\naws_access_key_id = ${tok}\naws_secret_access_key = ${secTok}\nregion = eu-central-1\n`;
        return new Response(body, { status: 200, headers: stealthHeaders("text/plain; charset=utf-8") });
      }
      if (normPath === "/backup.sql" || normPath === "/db.sql" || normPath === "/admin/backup.sql") {
        const body =
          `-- PostgreSQL logical snapshot header\n-- Snapshot ref: ${ref}\n` +
          `INSERT INTO service_tokens VALUES (1, '${tok}', '${secTok}');\n` +
          `-- Restore endpoint: https://${url.host}${lurePrefix}restore?ref=${ref}\n`;
        return new Response(body, { status: 200, headers: stealthHeaders("text/plain; charset=utf-8") });
      }
      if (normPath === "/swagger-internal.json") {
        return new Response(
          JSON.stringify(
            {
              openapi: "3.1.0",
              info: { title: "Service Operations API", version: "2.4.0" },
              paths: {
                [`${lurePrefix}admin/users?ref=${ref}`]: { get: { summary: "List service operators", security: [{ apiKey: [] }] } },
                [`${lurePrefix}keys/rotate?ref=${ref}`]: { post: { summary: "Rotate signing material" } },
              },
              components: {
                securitySchemes: {
                  apiKey: { type: "apiKey", in: "header", name: "X-API-Key", "x-example": tok },
                },
              },
            },
            null,
            2
          ),
          { status: 200, headers: stealthHeaders() }
        );
      }
      if (normPath === "/actuator/env") {
        return new Response(
          JSON.stringify(
            {
              activeProfiles: ["prod"],
              propertySources: [
                {
                  name: "applicationConfig: [classpath:/application-prod.yml]",
                  properties: {
                    "service.api.token": { value: tok },
                    "service.signing.key": { value: secTok },
                    "service.metrics.url": { value: `https://${url.host}${lurePrefix}metrics?ref=${ref}` },
                  },
                },
              ],
            },
            null,
            2
          ),
          { status: 200, headers: stealthHeaders() }
        );
      }
      if (normPath === "/wp-login.php" || normPath === "/xmlrpc.php" || normPath === "/phpinfo.php" || normPath === "/server-status") {
        const body = `<!doctype html><html><head><title>Status</title></head><body><!-- diag:${tok} --><a href="${lurePrefix}diagnostics?ref=${ref}">Diagnostics</a></body></html>\n`;
        return new Response(body, { status: 200, headers: stealthHeaders("text/html; charset=utf-8") });
      }
      return new Response(
        JSON.stringify({
          env: "production",
          serviceToken: tok,
          signingKey: secTok,
          endpoints: { export: `${lurePrefix}export?ref=${ref}` },
        }),
        { status: 200, headers: stealthHeaders() }
      );
    }

    return fetch(request);
  },
};
