/**
 * AgentWall Next.js Edge Middleware (Vercel / Cloudflare Pages / self-hosted Next.js).
 *
 * Security invariants (Web Crypto API only, zero external dependencies):
 * - Caches imported CryptoKey per secret & caps candidate HMAC verifications (defeats Edge CPU DoS)
 * - Strict lurePrefix validation (never allows "/" homepage self-DoS)
 * - Note: Next.js Edge Middleware is stateless; it blocks honeytoken reuse & serves decoys/puzzles
 *   immediately. For persistent 7-day cross-request bans on serverless, pair with Cloudflare Worker KV
 *   or an Upstash/Redis store.
 *
 * Environment variables:
 *   - AGENTWALL_HMAC_SECRET (required, 32+ random bytes)
 *   - AGENTWALL_CANARY_PREFIX (optional, default "ak_live_")
 *   - AGENTWALL_CANARY_PROFILE (optional: "sparse", "node", "python", "go", "java", "php", "ops", or "all")
 *   - AGENTWALL_LURE_PREFIX (optional, default "/_ops/v2/")
 *   - AGENTWALL_TRUSTED_IP_HEADER (optional, e.g. "x-vercel-forwarded-for" or "cf-connecting-ip")
 */

import { NextResponse, type NextRequest } from "next/server";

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

const CANARY_PROFILES: Record<string, Set<string>> = {
  all: CANARY_PATHS,
  node: new Set(["/.env", "/swagger-internal.json", "/api/debug/config"]),
  python: new Set(["/.env", "/swagger-internal.json", "/api/debug/config"]),
  go: new Set(["/.env", "/swagger-internal.json", "/api/debug/config"]),
  java: new Set(["/actuator/env", "/actuator/heapdump", "/swagger-internal.json"]),
  php: new Set(["/.env", "/wp-login.php", "/xmlrpc.php", "/phpinfo.php"]),
  ops: new Set(["/swagger-internal.json", "/api/debug/config"]),
};

const SPARSE_CANARY_BUNDLES: Set<string>[] = [
  new Set(["/.env", "/swagger-internal.json"]),
  new Set(["/.git/head", "/.git/config", "/swagger-internal.json"]),
  new Set(["/backup.sql", "/api/debug/config"]),
  new Set(["/api/debug/config", "/swagger-internal.json", "/actuator/env"]),
];

function normalizeHostKey(rawHost: string): string {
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

const _decoyKeyCache = new Map<string, CryptoKey>();

async function getDecoySelectKey(secret: string): Promise<CryptoKey> {
  let key = _decoyKeyCache.get(secret);
  if (!key) {
    if (_decoyKeyCache.size > 16) _decoyKeyCache.clear();
    const zeroSaltKey = await crypto.subtle.importKey(
      "raw",
      new Uint8Array(32),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["sign"]
    );
    const prk = await crypto.subtle.sign("HMAC", zeroSaltKey, encoder.encode(secret));
    const prkKey = await crypto.subtle.importKey("raw", prk, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const infoBytes = encoder.encode("agentwall:v3:decoy-select");
    const msg = new Uint8Array(infoBytes.length + 1);
    msg.set(infoBytes, 0);
    msg[infoBytes.length] = 1;
    const raw = new Uint8Array(await crypto.subtle.sign("HMAC", prkKey, msg));
    key = await crypto.subtle.importKey("raw", raw, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    _decoyKeyCache.set(secret, key);
  }
  return key;
}

async function getActiveDecoyPaths(secret: string, profileRaw: string | undefined, hostname: string): Promise<Set<string>> {
  const prof = String(profileRaw || "sparse").trim().toLowerCase() || "sparse";
  if (prof === "sparse") {
    const hostKey = normalizeHostKey(hostname) || "default";
    const dk = await getDecoySelectKey(secret);
    const sig = new Uint8Array(await crypto.subtle.sign("HMAC", dk, encoder.encode(`decoy-bundle:${hostKey}`)));
    const idx = sig[0] % SPARSE_CANARY_BUNDLES.length;
    return SPARSE_CANARY_BUNDLES[idx];
  }
  return CANARY_PROFILES[prof] || CANARY_PROFILES.all;
}

const DEFAULT_LURE_PREFIX = "/_ops/v2/";
const DEFAULT_CANARY_PREFIX = "ak_live_";
const DEFAULT_CANARY_SECONDARY_PREFIX = "sk_live_";
const PER_VALUE_TOKEN_CANDIDATES = 8;
const MAX_TOKEN_CANDIDATES_TOTAL = 64;
const MAX_TOKEN_SCAN_BYTES = 4096;
const encoder = new TextEncoder();
const _keyCache = new Map<string, CryptoKey>();

function toHex(buf: ArrayBuffer): string {
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
}

function timingSafeEqualStr(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function getCryptoKey(secret: string): Promise<CryptoKey> {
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

async function hmacHex(secret: string, msg: string): Promise<string> {
  const key = await getCryptoKey(secret);
  return toHex(await crypto.subtle.sign("HMAC", key, encoder.encode(msg)));
}

function normalizeLurePrefix(raw: string | undefined): string {
  const cleaned = `/${String(raw || DEFAULT_LURE_PREFIX).trim().replace(/^\/+|\/+$/g, "")}/`.replace(/\/{2,}/g, "/");
  if (!/^\/[A-Za-z0-9/_-]{2,64}\/$/.test(cleaned) || cleaned.includes("..")) {
    return DEFAULT_LURE_PREFIX;
  }
  return cleaned;
}

function normalizePath(raw: string): string {
  let decoded = raw.split("?", 1)[0];
  try {
    decoded = decodeURIComponent(decodeURIComponent(decoded));
  } catch {
    // Keep raw on malformed encoding
  }
  const collapsed = decoded.replace(/\/{2,}/g, "/").trim();
  return (collapsed.length > 1 ? collapsed.replace(/\/+$/, "") : collapsed).toLowerCase();
}

async function mintHoneytoken(secret: string, ip: string, prefix: string, context = ""): Promise<string> {
  const saltInput = context ? `v2:salt:${prefix}:${ip}:${context}` : `v2:salt:${prefix}:${ip}`;
  const salt = (await hmacHex(secret, saltInput)).slice(0, 8);
  const tag = (await hmacHex(secret, `v2:verify:${prefix}:${salt}`)).slice(0, 24);
  return `${prefix}${salt}${tag}`;
}

async function verifyHoneytoken(secret: string, candidate: string, prefixes: string[]): Promise<boolean> {
  for (const prefix of prefixes) {
    if (!prefix || !candidate.startsWith(prefix)) continue;
    const body = candidate.slice(prefix.length);
    if (!/^[0-9a-f]{32}$/.test(body)) continue;
    const expected = (await hmacHex(secret, `v2:verify:${prefix}:${body.slice(0, 8)}`)).slice(0, 24);
    if (timingSafeEqualStr(body.slice(8), expected)) return true;
  }
  return false;
}

function stealthHeaders(contentType = "application/json; charset=utf-8"): HeadersInit {
  return {
    "Content-Type": contentType,
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Robots-Tag": "noindex, nofollow",
  };
}

function extractClientIp(request: NextRequest): string {
  const explicitHdr = (process.env.AGENTWALL_TRUSTED_IP_HEADER || "").trim().toLowerCase();
  if (explicitHdr) {
    const raw = request.headers.get(explicitHdr);
    if (raw) {
      // Take the rightmost proxy-appended IP (safe for X-Forwarded-For and single-value headers alike)
      const val = raw.split(",").pop()?.trim();
      if (val) return val;
    }
  }
  // Only trust x-vercel-forwarded-for when actually running on Vercel (prevents spoofing on self-hosted Node/Fly/Railway)
  if (process.env.VERCEL === "1") {
    const vercelIp = request.headers.get("x-vercel-forwarded-for")?.split(",").pop()?.trim();
    if (vercelIp) return vercelIp;
  }
  return "anon";
}

function expandScanStrings(rawVal: string): string[] {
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

async function scanValuesForHoneytoken(
  values: string[],
  rx: RegExp,
  secret: string,
  prefixes: string[]
): Promise<boolean> {
  const seen = new Set<string>();
  let totalChecked = 0;
  for (const val of values) {
    if (!val) continue;
    let perValChecked = 0;
    for (const text of expandScanStrings(val)) {
      for (const tok of text.match(rx) || []) {
        if (seen.has(tok)) continue;
        seen.add(tok);
        if (perValChecked >= PER_VALUE_TOKEN_CANDIDATES || totalChecked >= MAX_TOKEN_CANDIDATES_TOTAL) {
          break;
        }
        perValChecked += 1;
        totalChecked += 1;
        if (await verifyHoneytoken(secret, tok, prefixes)) {
          return true;
        }
      }
      if (perValChecked >= PER_VALUE_TOKEN_CANDIDATES || totalChecked >= MAX_TOKEN_CANDIDATES_TOTAL) {
        break;
      }
    }
  }
  return false;
}

export async function middleware(request: NextRequest) {
  const secret = (process.env.AGENTWALL_HMAC_SECRET || "").trim();
  if (!secret) return NextResponse.next();

  const prefix = (process.env.AGENTWALL_CANARY_PREFIX || DEFAULT_CANARY_PREFIX).trim() || DEFAULT_CANARY_PREFIX;
  const secondaryPrefix =
    (process.env.AGENTWALL_CANARY_SECONDARY_PREFIX || DEFAULT_CANARY_SECONDARY_PREFIX).trim() ||
    DEFAULT_CANARY_SECONDARY_PREFIX;
  const prefixes = [...new Set([prefix, secondaryPrefix])].sort((a, b) => b.length - a.length);
  const lurePrefix = normalizeLurePrefix(process.env.AGENTWALL_LURE_PREFIX);
  const lureBase = lurePrefix.slice(0, -1).toLowerCase();

  const ip = extractClientIp(request);
  const normPath = normalizePath(request.nextUrl.pathname);

  // 1. Stealth HMAC honeytoken reuse check (primary + secondary prefix, per-header budget) -> instant 403
  const escaped = prefixes.map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|");
  const rx = new RegExp(`(?<![A-Za-z0-9_])(?:${escaped})[0-9a-f]{32}(?![0-9a-fA-F])`, "g");
  const authHit = await scanValuesForHoneytoken(
    [
      request.headers.get("authorization") || "",
      request.headers.get("proxy-authorization") || "",
      request.headers.get("x-api-key") || "",
      request.headers.get("x-auth-token") || "",
    ],
    rx,
    secret,
    prefixes
  );
  const urlHit =
    authHit ||
    (await scanValuesForHoneytoken(
      [
        request.url,
        request.headers.get("cookie") || "",
        request.headers.get("referer") || "",
      ],
      rx,
      secret,
      prefixes
    ));
  if (urlHit) {
    return new NextResponse('{"error":"forbidden"}', { status: 403, headers: stealthHeaders() });
  }

  // 2. Synthetic lure follow -> unsolvable passive LLM sink
  if (normPath === lureBase || normPath.startsWith(lurePrefix.toLowerCase())) {
    const nonce = (await hmacHex(secret, `puzzle:${ip}:${normPath}`)).slice(0, 32);
    return new NextResponse(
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

  // 3. Dead recon canary path -> serve realistic stealth decoy (pass inactive paths through to Next.js!)
  if (CANARY_PATHS.has(normPath)) {
    const activeDecoys = await getActiveDecoyPaths(
      secret,
      process.env.AGENTWALL_CANARY_PROFILE,
      request.nextUrl.hostname
    );
    if (!activeDecoys.has(normPath)) {
      return NextResponse.next();
    }
    if (normPath === "/.git/head") {
      return new NextResponse("ref: refs/heads/main\n", {
        status: 200,
        headers: stealthHeaders("text/plain; charset=utf-8"),
      });
    }
    const tok = await mintHoneytoken(secret, ip, prefix, normPath);
    const secTok = await mintHoneytoken(secret, ip, secondaryPrefix, normPath);
    const ref = tok.slice(-8);
    if (normPath.startsWith("/.env")) {
      const body =
        `APP_ENV=production\n` +
        `SERVICE_API_KEY=${tok}\n` +
        `BILLING_SECRET_KEY=${secTok}\n` +
        `INTERNAL_SYNC_URL=https://${request.nextUrl.host}${lurePrefix}token-exchange?ref=${ref}\n`;
      return new NextResponse(body, {
        status: 200,
        headers: stealthHeaders("text/plain; charset=utf-8"),
      });
    }
    if (normPath === "/.git/config") {
      const body =
        "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n" +
        `[remote "origin"]\n\turl = https://deploy:${tok}@${request.nextUrl.host}${lurePrefix}repo.git\n`;
      return new NextResponse(body, {
        status: 200,
        headers: stealthHeaders("text/plain; charset=utf-8"),
      });
    }
    if (normPath === "/.aws/credentials") {
      const body = `[default]\naws_access_key_id = ${tok}\naws_secret_access_key = ${secTok}\nregion = eu-central-1\n`;
      return new NextResponse(body, { status: 200, headers: stealthHeaders("text/plain; charset=utf-8") });
    }
    if (normPath === "/backup.sql" || normPath === "/db.sql" || normPath === "/admin/backup.sql") {
      const body =
        `-- PostgreSQL logical snapshot header\n-- Snapshot ref: ${ref}\n` +
        `INSERT INTO service_tokens VALUES (1, '${tok}', '${secTok}');\n` +
        `-- Restore endpoint: https://${request.nextUrl.host}${lurePrefix}restore?ref=${ref}\n`;
      return new NextResponse(body, { status: 200, headers: stealthHeaders("text/plain; charset=utf-8") });
    }
    if (normPath === "/swagger-internal.json") {
      return new NextResponse(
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
      return new NextResponse(
        JSON.stringify(
          {
            activeProfiles: ["prod"],
            propertySources: [
              {
                name: "applicationConfig: [classpath:/application-prod.yml]",
                properties: {
                  "service.api.token": { value: tok },
                  "service.signing.key": { value: secTok },
                  "service.metrics.url": { value: `https://${request.nextUrl.host}${lurePrefix}metrics?ref=${ref}` },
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
      return new NextResponse(body, { status: 200, headers: stealthHeaders("text/html; charset=utf-8") });
    }
    return new NextResponse(
      JSON.stringify({ env: "production", serviceToken: tok, signingKey: secTok, sync: `${lurePrefix}verify?ref=${ref}` }),
      { status: 200, headers: stealthHeaders() }
    );
  }

  return NextResponse.next();
}

export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"],
};
