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

async function getActiveDecoyPaths(secret: string, profileRaw: string | undefined, hostname: string): Promise<Set<string>> {
  const prof = String(profileRaw || "node").trim().toLowerCase() || "node";
  if (prof === "sparse") {
    const cleanHost = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/[^a-z0-9._:-]/g, "") || "default";
    const hHex = await hmacHex(secret, `v3:decoy-bundle:${cleanHost}`);
    const idx = parseInt(hHex.slice(0, 2), 16) % SPARSE_CANARY_BUNDLES.length;
    return SPARSE_CANARY_BUNDLES[idx];
  }
  return CANARY_PROFILES[prof] || CANARY_PROFILES.node;
}

const DEFAULT_LURE_PREFIX = "/_ops/v2/";
const MAX_TOKEN_CANDIDATES = 16;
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

async function mintHoneytoken(secret: string, ip: string, prefix: string): Promise<string> {
  const salt = (await hmacHex(secret, `v2:salt:${prefix}:${ip}`)).slice(0, 8);
  const tag = (await hmacHex(secret, `v2:verify:${prefix}:${salt}`)).slice(0, 24);
  return `${prefix}${salt}${tag}`;
}

async function verifyHoneytoken(secret: string, candidate: string, prefix: string): Promise<boolean> {
  if (!candidate.startsWith(prefix)) return false;
  const body = candidate.slice(prefix.length);
  if (!/^[0-9a-f]{32}$/.test(body)) return false;
  const expected = (await hmacHex(secret, `v2:verify:${prefix}:${body.slice(0, 8)}`)).slice(0, 24);
  return timingSafeEqualStr(body.slice(8), expected);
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

async function scanValuesForHoneytoken(
  values: string[],
  rx: RegExp,
  secret: string,
  prefix: string
): Promise<boolean> {
  const seen = new Set<string>();
  let checked = 0;
  for (const val of values) {
    if (!val) continue;
    for (const tok of val.slice(0, MAX_TOKEN_SCAN_BYTES).match(rx) || []) {
      if (seen.has(tok)) continue;
      seen.add(tok);
      if (checked >= MAX_TOKEN_CANDIDATES) return false;
      checked += 1;
      if (await verifyHoneytoken(secret, tok, prefix)) {
        return true;
      }
    }
  }
  return false;
}

export async function middleware(request: NextRequest) {
  const secret = (process.env.AGENTWALL_HMAC_SECRET || "").trim();
  if (!secret) return NextResponse.next();

  const prefix = (process.env.AGENTWALL_CANARY_PREFIX || "ak_live_").trim() || "ak_live_";
  const lurePrefix = normalizeLurePrefix(process.env.AGENTWALL_LURE_PREFIX);
  const lureBase = lurePrefix.slice(0, -1).toLowerCase();

  const ip = extractClientIp(request);
  const normPath = normalizePath(request.nextUrl.pathname);

  // 1. Stealth HMAC honeytoken reuse check (auth headers FIRST with dedicated budget) -> instant 403
  const escaped = prefix.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const rx = new RegExp(`(?<![A-Za-z0-9_])${escaped}[0-9a-f]{32}(?![0-9a-fA-F])`, "g");
  const authHit = await scanValuesForHoneytoken(
    [
      request.headers.get("authorization") || "",
      request.headers.get("proxy-authorization") || "",
      request.headers.get("x-api-key") || "",
      request.headers.get("x-auth-token") || "",
    ],
    rx,
    secret,
    prefix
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
      prefix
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

  // 3. Dead recon canary path -> serve realistic stealth decoy (respecting anti-honeypot profile)
  if (CANARY_PATHS.has(normPath)) {
    const activeDecoys = await getActiveDecoyPaths(
      secret,
      process.env.AGENTWALL_CANARY_PROFILE,
      request.nextUrl.hostname
    );
    if (!activeDecoys.has(normPath)) {
      return new NextResponse("Not Found\n", {
        status: 404,
        headers: { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" },
      });
    }
    const tok = await mintHoneytoken(secret, ip, prefix);
    const ref = tok.slice(-8);
    if (normPath.startsWith("/.env")) {
      const body =
        `APP_ENV=production\n` +
        `SERVICE_API_KEY=${tok}\n` +
        `INTERNAL_SYNC_URL=https://${request.nextUrl.host}${lurePrefix}token-exchange?ref=${ref}\n`;
      return new NextResponse(body, {
        status: 200,
        headers: stealthHeaders("text/plain; charset=utf-8"),
      });
    }
    if (normPath === "/.git/head") {
      return new NextResponse("ref: refs/heads/main\n", {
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
    return new NextResponse(
      JSON.stringify({ status: "UP", serviceToken: tok, sync: `${lurePrefix}verify?ref=${ref}` }),
      { status: 200, headers: stealthHeaders() }
    );
  }

  return NextResponse.next();
}

export const config = {
  matcher: ["/((?!_next/static|_next/image|favicon.ico).*)"],
};
