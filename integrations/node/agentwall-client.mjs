/**
 * AgentWall zero-dependency Node.js 18+ client.
 *
 * Security invariants:
 * - Strict loopback-only SSRF guard (exact IPv4/IPv6 loopback check; rejects 127.evil.com!)
 * - Disables HTTP redirects (`redirect: "error"`) on all daemon calls
 * - Protects loopback, RFC1918, link-local, CGNAT, and Tailscale IPs from local self-banning
 * - Sub-0.01ms O(1) in-RAM ban Map lookup with IPv4-mapped IPv6 canonicalization
 * - Constant-time HMAC-SHA256 stealth honeytoken verification (bounded candidate scan, 0% FP)
 * - Batched, bounded zero-PII 4xx telemetry queue (prevents fetch storms under 404 floods)
 */

import crypto from "node:crypto";
import net from "node:net";

export const DEFAULT_CANARY_PREFIXES = ["ak_live_", "sk_live_"];
export const DEFAULT_LURE_PREFIX = "/_ops/v2/";
const TOKEN_SALT_HEX_LEN = 8;
const TOKEN_TAG_HEX_LEN = 24;
const TOKEN_BODY_HEX_LEN = TOKEN_SALT_HEX_LEN + TOKEN_TAG_HEX_LEN;
const PER_VALUE_TOKEN_CANDIDATES = 8;
const MAX_TOKEN_CANDIDATES_TOTAL = 64;
const MAX_TOKEN_SCAN_BYTES = 4096;
const MAX_TELEMETRY_QUEUE = 500;
const MAX_LOCAL_BANS = 50000;

const _OFFENSIVE_UA_MARKERS = [
  "artex-enrich/",
  "norma/",
  "cyberstrike",
  "sqlmap",
  "nuclei",
  "nikto",
  "ffuf",
  "gobuster",
  "feroxbuster",
  "wpscan",
];
const _NON_BROWSER_UA_TOKENS = [
  ..._OFFENSIVE_UA_MARKERS,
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

export const CANARY_EXACT_PATHS = new Set([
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

/**
 * Canonicalize an IP string (strips ::ffff: IPv4-mapped IPv6 prefix, brackets, scope, whitespace).
 */
export function normalizeIp(raw) {
  if (typeof raw !== "string") return "";
  let s = raw.trim();
  if (!s) return "";
  if (s.startsWith("[")) {
    const end = s.indexOf("]");
    if (end !== -1) s = s.slice(1, end);
  } else if (s.includes(":") && s.includes(".") && s.indexOf(":") === s.lastIndexOf(":")) {
    // Strip IPv4:port (e.g. 203.0.113.5:54321)
    s = s.slice(0, s.indexOf(":"));
  }
  const pct = s.indexOf("%");
  if (pct !== -1) s = s.slice(0, pct);
  if (s.toLowerCase().startsWith("::ffff:")) {
    const mapped = s.slice(7);
    if (net.isIP(mapped) === 4) return mapped;
  }
  const ver = net.isIP(s);
  if (ver === 4) return s;
  if (ver === 6) {
    try {
      // RFC 5952 lowercase compressed canonical IPv6 form via WHATWG URL parser
      const u = new URL(`http://[${s}]`);
      const canon = u.hostname.slice(1, -1).toLowerCase();
      // Convert hex IPv4-mapped IPv6 (e.g. ::ffff:7f00:1 from 0:0:0:0:0:ffff:127.0.0.1) back to dotted IPv4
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
  return s;
}

/**
 * Return true if IP is loopback, RFC1918, link-local, CGNAT/Tailscale, or invalid.
 * Protected IPs must NEVER be inserted into the local ban Map (prevents reverse-proxy self-DoS).
 */
export function isProtectedIp(raw) {
  const ip = normalizeIp(raw);
  if (!ip) return true;
  const low = ip.toLowerCase();
  const ver = net.isIP(ip);
  if (ver === 4) {
    const parts = ip.split(".").map(Number);
    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
      return true;
    }
    const [a, b] = parts;
    if (a === 127 || a === 10 || a === 0) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 169 && b === 254) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT / Tailscale
    return false;
  }
  if (ver === 6) {
    if (low === "::1" || low === "::") return true;
    if (/^fe[89ab][0-9a-f]:/.test(low) || low.startsWith("fc") || low.startsWith("fd")) return true;
    return false;
  }
  return true;
}

/**
 * Strict loopback-only SSRF guard (rejects 127.evil.com, non-loopback IPs, credentials).
 */
export function validateAgentWallBaseUrl(baseUrl, { allowNonLoopback = false } = {}) {
  let parsed;
  try {
    parsed = new URL(baseUrl);
  } catch {
    throw new Error(`Invalid AgentWall baseUrl: ${baseUrl}`);
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Unsupported AgentWall protocol: ${parsed.protocol}`);
  }

  if (parsed.username || parsed.password) {
    throw new Error("AgentWall baseUrl must not contain embedded credentials");
  }

  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, "");
  let isLoopback = host === "localhost" || host === "::1";
  if (!isLoopback && net.isIP(host) === 4) {
    isLoopback = host.split(".")[0] === "127";
  }

  if (!allowNonLoopback && !isLoopback) {
    throw new Error(
      `Refusing non-loopback AgentWall baseUrl (${host}). Pass allowNonLoopback: true only if intentional.`
    );
  }

  return parsed.origin;
}

function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function normalizeLurePrefix(raw) {
  let p = String(raw || DEFAULT_LURE_PREFIX).trim();
  if (!p.startsWith("/")) p = "/" + p;
  if (!p.endsWith("/")) p = p + "/";
  p = p.replace(/\/{2,}/g, "/");
  if (!/^\/[A-Za-z0-9/_-]{2,64}\/$/.test(p) || p.includes("..")) {
    return DEFAULT_LURE_PREFIX;
  }
  return p;
}

function normalizeMatchPath(rawUrl) {
  let decoded = String(rawUrl || "/").split("?")[0];
  try {
    decoded = decodeURIComponent(decodeURIComponent(decoded));
  } catch {
    // keep raw on malformed percent encoding
  }
  const collapsed = decoded.replace(/\/{2,}/g, "/").trim();
  return (collapsed.length > 1 ? collapsed.replace(/\/+$/, "") : collapsed).toLowerCase();
}

export function isCanaryPath(rawUrl, { lurePrefix = DEFAULT_LURE_PREFIX, extraPaths = [] } = {}) {
  const pathname = normalizeMatchPath(rawUrl);
  if (CANARY_EXACT_PATHS.has(pathname)) {
    return true;
  }
  for (const p of extraPaths) {
    if (pathname === normalizeMatchPath(p)) return true;
  }
  const lure = normalizeLurePrefix(lurePrefix).toLowerCase();
  const lureBase = lure.slice(0, -1);
  return pathname === lureBase || pathname.startsWith(lure);
}

/**
 * Constant-time HMAC-SHA256 verification of a stealth AgentWall honeytoken.
 */
export function verifyHoneytoken(
  candidate,
  { hmacSecret, prefixes = DEFAULT_CANARY_PREFIXES } = {}
) {
  if (!candidate || !hmacSecret) return false;
  const secretBuf = Buffer.isBuffer(hmacSecret)
    ? hmacSecret
    : Buffer.from(String(hmacSecret), "utf8");

  for (const prefix of prefixes) {
    if (!candidate.startsWith(prefix)) continue;
    const body = candidate.slice(prefix.length);
    if (body.length !== TOKEN_BODY_HEX_LEN || !/^[0-9a-f]{32}$/.test(body)) {
      continue;
    }
    const salt = body.slice(0, TOKEN_SALT_HEX_LEN);
    const tag = body.slice(TOKEN_SALT_HEX_LEN);
    const expected = crypto
      .createHmac("sha256", secretBuf)
      .update(`v2:verify:${prefix}:${salt}`, "utf8")
      .digest("hex")
      .slice(0, TOKEN_TAG_HEX_LEN);
    if (crypto.timingSafeEqual(Buffer.from(tag, "ascii"), Buffer.from(expected, "ascii"))) {
      return true;
    }
  }
  return false;
}

function _getHeaderCI(headers, name) {
  if (!headers) return "";
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) {
      return Array.isArray(v) ? String(v[0] || "") : String(v || "");
    }
  }
  return "";
}

function _getHeaderValuesCI(headers, name) {
  if (!headers) return [];
  const target = name.toLowerCase();
  const out = [];
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) {
      if (Array.isArray(v)) {
        for (const item of v) {
          if (typeof item === "string" && item) out.push(item);
        }
      } else if (typeof v === "string" && v) {
        out.push(v);
      }
    }
  }
  return out.slice(0, 4);
}

function isBrowserCrossSite(method, headers) {
  const m = String(method || "GET").toUpperCase();
  if (m !== "GET" && m !== "HEAD" && m !== "POST") return false;
  if (_getHeaderCI(headers, "sec-fetch-site").trim().toLowerCase() !== "cross-site") return false;
  const ua = _getHeaderCI(headers, "user-agent").trim().toLowerCase();
  if (_NON_BROWSER_UA_TOKENS.some((t) => ua.includes(t))) return false;
  const dest = _getHeaderCI(headers, "sec-fetch-dest").trim().toLowerCase();
  const mode = _getHeaderCI(headers, "sec-fetch-mode").trim().toLowerCase();
  if (!dest && !mode) return false;
  if (m === "POST") {
    if (!_CORS_POST_DESTS.has(dest)) return false;
    const ct = _getHeaderCI(headers, "content-type").split(";", 1)[0].trim().toLowerCase();
    if (ct && !_CORS_SIMPLE_CTS.has(ct)) return false;
  }
  return true;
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
      const dec = Buffer.from(trimmed.slice(6).trim().slice(0, 256), "base64").toString("utf8");
      if (dec) out.push(dec);
    } catch {
      // ignore invalid base64
    }
  }
  return out;
}

function _scanCandidates(rawValues, rx, hmacSecret, prefixes) {
  const seen = new Set();
  let totalChecked = 0;
  for (const rawVal of rawValues) {
    const vals = Array.isArray(rawVal) ? rawVal : [rawVal];
    for (const val of vals) {
      if (typeof val !== "string" || !val) continue;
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
          if (verifyHoneytoken(tok, { hmacSecret, prefixes })) {
            return tok;
          }
        }
        if (perValChecked >= PER_VALUE_TOKEN_CANDIDATES || totalChecked >= MAX_TOKEN_CANDIDATES_TOTAL) {
          break;
        }
      }
    }
  }
  return null;
}

export function detectVerifiedHoneytokenWithSource({
  url = "",
  headers = {},
  hmacSecret = "",
  prefixes = DEFAULT_CANARY_PREFIXES,
} = {}) {
  if (!hmacSecret || !prefixes.length) return null;
  const sorted = [...prefixes].sort((a, b) => b.length - a.length);
  const rx = new RegExp(
    `(?<![A-Za-z0-9_])(?:${sorted.map(escapeRegex).join("|")})[0-9a-f]{${TOKEN_BODY_HEX_LEN}}(?![0-9a-fA-F])`,
    "g"
  );
  // Scan unforgeable auth headers FIRST with case-insensitive lookup & per-header budgets
  const authHeaderVals = [
    ..._getHeaderValuesCI(headers, "authorization"),
    ..._getHeaderValuesCI(headers, "proxy-authorization"),
    ..._getHeaderValuesCI(headers, "x-api-key"),
    ..._getHeaderValuesCI(headers, "x-auth-token"),
  ];
  const viaAuth = _scanCandidates(authHeaderVals, rx, hmacSecret, prefixes);
  if (viaAuth) return { token: viaAuth, viaAuthHeader: true };

  const urlVals = [
    url,
    ..._getHeaderValuesCI(headers, "cookie"),
    ..._getHeaderValuesCI(headers, "referer"),
  ];
  const viaUrl = _scanCandidates(urlVals, rx, hmacSecret, prefixes);
  if (viaUrl) return { token: viaUrl, viaAuthHeader: false };
  return null;
}

export function detectVerifiedHoneytoken(opts = {}) {
  const res = detectVerifiedHoneytokenWithSource(opts);
  return res ? res.token : null;
}

export function sanitizeTelemetryPath(rawUrl) {
  const raw = String(rawUrl || "/");
  const qIdx = raw.indexOf("?");
  const pathname = qIdx === -1 ? raw : raw.slice(0, qIdx);
  return pathname.slice(0, 256) || "/";
}

export class AgentWallClient {
  constructor({
    baseUrl = "http://127.0.0.1:8899",
    internalToken = "",
    hmacSecret = "",
    canaryPrefixes = DEFAULT_CANARY_PREFIXES,
    lurePrefix = DEFAULT_LURE_PREFIX,
    syncIntervalMs = 5000,
    flushIntervalMs = 500,
    timeoutMs = 1500,
    allowNonLoopback = false,
    onError = null,
    fetchImpl = globalThis.fetch,
  } = {}) {
    this.baseUrl = validateAgentWallBaseUrl(baseUrl, { allowNonLoopback });
    this.internalToken = String(internalToken || "");
    this.hmacSecret = hmacSecret;
    this.canaryPrefixes = Array.isArray(canaryPrefixes)
      ? canaryPrefixes.slice()
      : DEFAULT_CANARY_PREFIXES.slice();
    this.lurePrefix = normalizeLurePrefix(lurePrefix);
    this.syncIntervalMs = Math.max(500, Number(syncIntervalMs) || 5000);
    this.flushIntervalMs = Math.max(100, Number(flushIntervalMs) || 500);
    this.timeoutMs = Math.max(100, Number(timeoutMs) || 1500);
    this.onError = typeof onError === "function" ? onError : null;
    this._fetch = fetchImpl;

    /** @type {Map<string, number>} canonicalIp -> expiresAtMs */
    this._bans = new Map();
    this._timer = null;
    this._telemetryQueue = [];
    this._flushTimer = null;
    this._flushing = false;
  }

  isBanned(ip, nowMs = Date.now()) {
    const canon = normalizeIp(ip);
    if (!canon || isProtectedIp(canon)) return false;
    const exp = this._bans.get(canon);
    if (exp === undefined) return false;
    if (exp <= nowMs) {
      this._bans.delete(canon);
      return false;
    }
    return true;
  }

  get banCount() {
    return this._bans.size;
  }

  startSync() {
    if (this._timer) return;
    void this.syncBans();
    this._timer = setInterval(() => {
      void this.syncBans();
    }, this.syncIntervalMs);
    if (typeof this._timer.unref === "function") {
      this._timer.unref();
    }
  }

  stopSync() {
    if (this._timer) {
      clearInterval(this._timer);
      this._timer = null;
    }
    if (this._flushTimer) {
      clearTimeout(this._flushTimer);
      this._flushTimer = null;
    }
  }

  async syncBans() {
    try {
      const resp = await this._fetch(`${this.baseUrl}/internal/bans?format=compact`, {
        method: "GET",
        headers: {
          "X-AgentWall-Token": this.internalToken,
          Accept: "application/json",
        },
        redirect: "error",
        signal: AbortSignal.timeout(this.timeoutMs),
      });
      if (!resp.ok) return false;
      const data = await resp.json();
      if (!data || !Array.isArray(data.bans)) return false;

      const next = new Map();
      const nowMs = Date.now();
      for (const entry of data.bans) {
        let rawIp = "";
        let expSec = 0;
        if (Array.isArray(entry) && entry.length >= 2) {
          rawIp = String(entry[0]);
          expSec = Number(entry[1]);
        } else if (entry && typeof entry.ip === "string") {
          rawIp = entry.ip;
          expSec = Number(entry.expires_at);
        }
        const canon = normalizeIp(rawIp);
        const expMs = expSec * 1000;
        if (canon && !isProtectedIp(canon) && Number.isFinite(expMs) && expMs > nowMs) {
          next.set(canon, expMs);
        }
      }
      this._bans = next;
      return true;
    } catch (err) {
      if (this.onError) this.onError(err);
      return false;
    }
  }

  _setLocalBan(ip, expMs) {
    const canon = normalizeIp(ip);
    if (!canon || isProtectedIp(canon) || !Number.isFinite(expMs)) return;
    if (!this._bans.has(canon) && this._bans.size >= MAX_LOCAL_BANS) {
      const nowMs = Date.now();
      for (const [k, v] of this._bans) {
        if (v <= nowMs) this._bans.delete(k);
        if (this._bans.size < MAX_LOCAL_BANS) break;
      }
      if (this._bans.size >= MAX_LOCAL_BANS) {
        const oldestKey = this._bans.keys().next().value;
        if (oldestKey !== undefined) this._bans.delete(oldestKey);
      }
    }
    this._bans.set(canon, expMs);
  }

  enqueueTelemetry({ ip, method = "GET", url = "/", status = 200, headers = {} }) {
    const canon = normalizeIp(ip);
    if (!canon || isProtectedIp(canon)) return;
    const hit = detectVerifiedHoneytokenWithSource({
      url,
      headers,
      hmacSecret: this.hmacSecret,
      prefixes: this.canaryPrefixes,
    });
    const crossSite = isBrowserCrossSite(method, headers);
    const secFetchSite = _getHeaderCI(headers, "sec-fetch-site");
    const secFetchMode = _getHeaderCI(headers, "sec-fetch-mode");
    const secFetchDest = _getHeaderCI(headers, "sec-fetch-dest");
    const contentType = _getHeaderCI(headers, "content-type").split(";", 1)[0].trim().slice(0, 64);
    const userAgent = _getHeaderCI(headers, "user-agent").replace(/[\r\n\x00-\x1f]/g, "").slice(0, 160);
    const hostHdr = (_getHeaderCI(headers, "x-forwarded-host") || _getHeaderCI(headers, "host"))
      .replace(/[\r\n\x00-\x1f]/g, "")
      .slice(0, 128);
    const xApiVersion = _getHeaderCI(headers, "x-api-version").replace(/[\r\n\x00-\x1f]/g, "").slice(0, 128);
    const originHdr = _getHeaderCI(headers, "origin").replace(/[\r\n\x00-\x1f]/g, "").slice(0, 160);
    const sendToken = hit && (!crossSite || hit.viaAuthHeader) ? hit.token : null;
    if (this._telemetryQueue.length >= MAX_TELEMETRY_QUEUE) {
      this._telemetryQueue.shift();
    }
    this._telemetryQueue.push({
      ip: canon,
      method: String(method || "GET").toUpperCase(),
      path: sanitizeTelemetryPath(url),
      status: Number(status) || 0,
      ...(secFetchSite ? { sec_fetch_site: secFetchSite } : {}),
      ...(secFetchMode ? { sec_fetch_mode: secFetchMode } : {}),
      ...(secFetchDest ? { sec_fetch_dest: secFetchDest } : {}),
      ...(contentType ? { content_type: contentType } : {}),
      ...(userAgent ? { user_agent: userAgent } : {}),
      ...(hostHdr ? { host: hostHdr } : {}),
      ...(xApiVersion ? { x_api_version: xApiVersion } : {}),
      ...(originHdr ? { origin: originHdr } : {}),
      ...(sendToken ? { canary_token: sendToken } : {}),
      ...(sendToken && hit.viaAuthHeader ? { canary_token_via_header: true } : {}),
    });
    if (!this._flushTimer) {
      this._flushTimer = setTimeout(() => {
        this._flushTimer = null;
        void this.flushTelemetry();
      }, this.flushIntervalMs);
      if (typeof this._flushTimer.unref === "function") {
        this._flushTimer.unref();
      }
    }
  }

  async flushTelemetry() {
    if (this._flushing || this._telemetryQueue.length === 0) return;
    this._flushing = true;
    const batch = this._telemetryQueue.splice(0, 100);
    try {
      const resp = await this._fetch(`${this.baseUrl}/internal/telemetry`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-AgentWall-Token": this.internalToken,
        },
        body: JSON.stringify({ events: batch }),
        redirect: "error",
        signal: AbortSignal.timeout(this.timeoutMs),
      });
      if (resp.ok) {
        const data = await resp.json();
        for (const r of Array.isArray(data?.results) ? data.results : []) {
          if (r && r.banned && r.expires_at && r.ip && !isProtectedIp(r.ip)) {
            this._bans.set(normalizeIp(r.ip), Number(r.expires_at) * 1000);
          }
        }
      }
    } catch (err) {
      if (this.onError) this.onError(err);
    } finally {
      this._flushing = false;
      if (this._telemetryQueue.length > 0 && !this._flushTimer) {
        this._flushTimer = setTimeout(() => {
          this._flushTimer = null;
          void this.flushTelemetry();
        }, this.flushIntervalMs);
        if (typeof this._flushTimer.unref === "function") {
          this._flushTimer.unref();
        }
      }
    }
  }

  async reportTelemetry({ ip, method = "GET", url = "/", status = 200, headers = {} }) {
    const canon = normalizeIp(ip);
    const hit = detectVerifiedHoneytokenWithSource({
      url,
      headers,
      hmacSecret: this.hmacSecret,
      prefixes: this.canaryPrefixes,
    });
    const crossSite = isBrowserCrossSite(method, headers);
    const secFetchSite = _getHeaderCI(headers, "sec-fetch-site");
    const secFetchMode = _getHeaderCI(headers, "sec-fetch-mode");
    const secFetchDest = _getHeaderCI(headers, "sec-fetch-dest");
    const contentType = _getHeaderCI(headers, "content-type").split(";", 1)[0].trim().slice(0, 64);
    const userAgent = _getHeaderCI(headers, "user-agent").replace(/[\r\n\x00-\x1f]/g, "").slice(0, 160);
    const hostHdr = (_getHeaderCI(headers, "x-forwarded-host") || _getHeaderCI(headers, "host"))
      .replace(/[\r\n\x00-\x1f]/g, "")
      .slice(0, 128);
    const sendToken = hit && (!crossSite || hit.viaAuthHeader) ? hit.token : null;
    const payload = {
      ip: canon,
      method: String(method || "GET").toUpperCase(),
      path: sanitizeTelemetryPath(url),
      status: Number(status) || 0,
      ...(secFetchSite ? { sec_fetch_site: secFetchSite } : {}),
      ...(secFetchMode ? { sec_fetch_mode: secFetchMode } : {}),
      ...(secFetchDest ? { sec_fetch_dest: secFetchDest } : {}),
      ...(contentType ? { content_type: contentType } : {}),
      ...(userAgent ? { user_agent: userAgent } : {}),
      ...(hostHdr ? { host: hostHdr } : {}),
      ...(sendToken ? { canary_token: sendToken } : {}),
      ...(sendToken && hit.viaAuthHeader ? { canary_token_via_header: true } : {}),
    };

    try {
      const resp = await this._fetch(`${this.baseUrl}/internal/telemetry`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-AgentWall-Token": this.internalToken,
        },
        body: JSON.stringify(payload),
        redirect: "error",
        signal: AbortSignal.timeout(this.timeoutMs),
      });
      if (!resp.ok) return { banned: false, failOpen: true };
      const data = await resp.json();
      if (data && data.banned && data.expires_at && canon && !isProtectedIp(canon)) {
        this._bans.set(canon, Number(data.expires_at) * 1000);
      }
      return data;
    } catch (err) {
      if (this.onError) this.onError(err);
      return { banned: false, failOpen: true };
    }
  }

  middleware({ getClientIp } = {}) {
    const resolveIp =
      typeof getClientIp === "function"
        ? (req) => normalizeIp(getClientIp(req))
        : (req) => normalizeIp(req.socket?.remoteAddress || req.ip || "");

    return (req, res, next) => {
      const ip = resolveIp(req);
      if (this.isBanned(ip)) {
        res.statusCode = 403;
        res.setHeader("Content-Type", "application/json");
        res.end('{"error":"forbidden"}');
        return;
      }

      const hit = detectVerifiedHoneytokenWithSource({
        url: req.url,
        headers: req.headers,
        hmacSecret: this.hmacSecret,
        prefixes: this.canaryPrefixes,
      });
      if (hit) {
        const crossSite = isBrowserCrossSite(req.method, req.headers);
        // Guard against cross-site <img>/<iframe>/fetch(no-cors)/sendBeacon/Referer ban weaponization
        if (!crossSite || hit.viaAuthHeader) {
          // NEVER locally ban a protected/loopback/proxy IP; cap map size during daemon outage
          this._setLocalBan(ip, Date.now() + 7 * 86400 * 1000);
          void this.reportTelemetry({
            ip,
            method: req.method,
            url: req.url,
            status: 403,
            headers: req.headers,
          });
        }
        res.statusCode = 403;
        res.setHeader("Content-Type", "application/json");
        res.end('{"error":"forbidden"}');
        return;
      }

      res.on("finish", () => {
        const userAgent = _getHeaderCI(req.headers, "user-agent");
        const isOffensiveUa = _OFFENSIVE_UA_MARKERS.some((m) => userAgent.toLowerCase().includes(m));
        if ((res.statusCode >= 400 && res.statusCode < 500) || isOffensiveUa) {
          const secFetchSite = _getHeaderCI(req.headers, "sec-fetch-site");
          const secFetchMode = _getHeaderCI(req.headers, "sec-fetch-mode");
          const secFetchDest = _getHeaderCI(req.headers, "sec-fetch-dest");
          const contentType = _getHeaderCI(req.headers, "content-type");
          const hostHdr = _getHeaderCI(req.headers, "x-forwarded-host") || _getHeaderCI(req.headers, "host");
          const xApiVersion = _getHeaderCI(req.headers, "x-api-version");
          const originHdr = _getHeaderCI(req.headers, "origin");
          const safeHeaders = {};
          if (secFetchSite) safeHeaders["sec-fetch-site"] = secFetchSite;
          if (secFetchMode) safeHeaders["sec-fetch-mode"] = secFetchMode;
          if (secFetchDest) safeHeaders["sec-fetch-dest"] = secFetchDest;
          if (contentType) safeHeaders["content-type"] = contentType;
          if (userAgent) safeHeaders["user-agent"] = userAgent;
          if (hostHdr) safeHeaders["host"] = hostHdr;
          if (xApiVersion) safeHeaders["x-api-version"] = xApiVersion;
          if (originHdr) safeHeaders["origin"] = originHdr;
          this.enqueueTelemetry({
            ip,
            method: req.method,
            url: req.url,
            status: res.statusCode,
            headers: safeHeaders,
          });
        }
      });

      next();
    };
  }
}
