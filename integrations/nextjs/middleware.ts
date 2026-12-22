/**
 * AgentWall Next.js Edge Middleware (Vercel / Cloudflare Pages / self-hosted Next.js).
 *
 * Zero external dependencies (Web Crypto API only).
 * Copy into your Next.js project as `middleware.ts` and configure:
 *   - AGENTWALL_HMAC_SECRET (32+ random bytes)
 *   - AGENTWALL_CANARY_PREFIX (optional, default "ak_live_")
 *   - AGENTWALL_LURE_PREFIX (optional, default "/_ops/v2/")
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

const encoder = new TextEncoder();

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

async function hmacHex(secret: string, msg: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  return toHex(await crypto.subtle.sign("HMAC", key, encoder.encode(msg)));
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

export async function middleware(request: NextRequest) {
  const secret = (process.env.AGENTWALL_HMAC_SECRET || "").trim();
  if (!secret) return NextResponse.next();

  const prefix = (process.env.AGENTWALL_CANARY_PREFIX || "ak_live_").trim() || "ak_live_";
  const lureRaw = (process.env.AGENTWALL_LURE_PREFIX || "/_ops/v2/").trim();
  const lurePrefix = `/${lureRaw.replace(/^\/+|\/+$/g, "")}/`;
  const lureBase = lurePrefix.slice(0, -1).toLowerCase();

  const ip =
    request.headers.get("cf-connecting-ip") ||
    request.headers.get("x-real-ip") ||
    request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ||
    "unknown";

  const normPath = normalizePath(request.nextUrl.pathname);

  // 1. Stealth HMAC honeytoken reuse check -> instant 403
  const escaped = prefix.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const rx = new RegExp(`${escaped}[0-9a-f]{32}`, "g");
  for (const val of [
    request.url,
    request.headers.get("authorization") || "",
    request.headers.get("x-api-key") || "",
    request.headers.get("x-auth-token") || "",
    request.headers.get("cookie") || "",
  ]) {
    for (const tok of val.match(rx) || []) {
      if (await verifyHoneytoken(secret, tok, prefix)) {
        return new NextResponse('{"error":"forbidden"}', { status: 403, headers: stealthHeaders() });
      }
    }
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

  // 3. Dead recon canary path -> serve realistic stealth decoy
  if (CANARY_PATHS.has(normPath)) {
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
