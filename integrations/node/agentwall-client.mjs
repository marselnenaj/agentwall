/**
 * AgentWall zero-dependency Node.js 18+ client.
 *
 * Features:
 * - Strict loopback-only SSRF guard (rejects non-loopback baseUrl by default)
 * - Sub-0.01ms in-RAM ban Map lookup with IPv4-mapped IPv6 canonicalization
 * - Fail-open design (daemon outage never breaks legitimate traffic)
 * - Cryptographically verified stealth HMAC-SHA256 honeytoken detection
 *   (zero false positives even when using your real production key prefix!)
 * - Zero-PII telemetry (strips credentials, cookies, and query secrets)
 */

import crypto from "node:crypto";

export const DEFAULT_CANARY_PREFIXES = ["ak_live_", "sk_live_"];
export const DEFAULT_LURE_PREFIX = "/_ops/v2/";
const TOKEN_SALT_HEX_LEN = 8;
const TOKEN_TAG_HEX_LEN = 24;
const TOKEN_BODY_HEX_LEN = TOKEN_SALT_HEX_LEN + TOKEN_TAG_HEX_LEN;

export const CANARY_EXACT_PATHS = new Set([
  "/.env",
  "/.env.local",
  "/.env.production",
  "/.git/config",
  "/.git/HEAD",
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

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);

/**
 * Canonicalize an IP string (strips ::ffff: IPv4-mapped IPv6 prefix, brackets, whitespace).
 */
export function normalizeIp(raw) {
  if (typeof raw !== "string") return "";
  let s = raw.trim();
  if (!s) return "";
  if (s.startsWith("[")) {
    const end = s.indexOf("]");
    if (end !== -1) s = s.slice(1, end);
  }
  const pct = s.indexOf("%");
  if (pct !== -1) s = s.slice(0, pct);
  if (s.toLowerCase().startsWith("::ffff:")) {
    s = s.slice(7);
  }
  return s;
}

/**
 * Enforce loopback-only AgentWall daemon URL to prevent accidental SSRF.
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

  const host = parsed.hostname.toLowerCase();
  const isLoopback = LOOPBACK_HOSTS.has(host) || host.startsWith("127.");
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
  return p;
}

export function isCanaryPath(rawUrl, { lurePrefix = DEFAULT_LURE_PREFIX, extraPaths = [] } = {}) {
  const pathname = String(rawUrl || "/").split("?")[0];
  if (CANARY_EXACT_PATHS.has(pathname)) {
    return true;
  }
  for (const p of extraPaths) {
    if (pathname === p) return true;
  }
  const lure = normalizeLurePrefix(lurePrefix);
  const lureBase = lure.slice(0, -1);
  return pathname === lureBase || pathname.startsWith(lure);
}

/**
 * Constant-time HMAC-SHA256 verification of a stealth AgentWall honeytoken.
 * Real production keys sharing the exact same prefix fail this check -> 0% FP.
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
      return false;
    }
    const salt = body.slice(0, TOKEN_SALT_HEX_LEN);
    const tag = body.slice(TOKEN_SALT_HEX_LEN);
    const expected = crypto
      .createHmac("sha256", secretBuf)
      .update(`v2:verify:${prefix}:${salt}`, "utf8")
      .digest("hex")
      .slice(0, TOKEN_TAG_HEX_LEN);
    return crypto.timingSafeEqual(Buffer.from(tag, "ascii"), Buffer.from(expected, "ascii"));
  }
  return false;
}

/**
 * Scan request headers/URL for cryptographically verified stealth honeytokens.
 * Requires hmacSecret so real production keys with identical prefixes are NEVER flagged.
 */
export function detectVerifiedHoneytoken({
  url = "",
  headers = {},
  hmacSecret = "",
  prefixes = DEFAULT_CANARY_PREFIXES,
} = {}) {
  if (!hmacSecret || !prefixes.length) return null;
  const rx = new RegExp(
    `(?:${prefixes.map(escapeRegex).join("|")})[0-9a-f]{${TOKEN_BODY_HEX_LEN}}`,
    "g"
  );
  const candidates = [
    url,
    headers.authorization,
    headers.Authorization,
    headers["x-api-key"],
    headers["X-API-Key"],
    headers.cookie,
    headers.Cookie,
  ];
  for (const val of candidates) {
    if (typeof val !== "string" || !val) continue;
    const matches = val.match(rx);
    if (!matches) continue;
    for (const tok of matches) {
      if (verifyHoneytoken(tok, { hmacSecret, prefixes })) {
        return tok;
      }
    }
  }
  return null;
}

/**
 * Strip query strings and PII before sending telemetry to AgentWall.
 */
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
    this.timeoutMs = Math.max(100, Number(timeoutMs) || 1500);
    this.onError = typeof onError === "function" ? onError : null;
    this._fetch = fetchImpl;

    /** @type {Map<string, number>} canonicalIp -> expiresAtMs */
    this._bans = new Map();
    this._timer = null;
  }

  /**
   * O(1) (< 0.01ms) in-RAM ban check with IPv4-mapped IPv6 canonicalization.
   */
  isBanned(ip, nowMs = Date.now()) {
    const canon = normalizeIp(ip);
    if (!canon) return false;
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
  }

  /**
   * Pull active bans from GET /internal/bans. Fails open on error/timeout.
   */
  async syncBans() {
    try {
      const resp = await this._fetch(`${this.baseUrl}/internal/bans`, {
        method: "GET",
        headers: {
          "X-AgentWall-Token": this.internalToken,
          Accept: "application/json",
        },
        signal: AbortSignal.timeout(this.timeoutMs),
      });
      if (!resp.ok) return false;
      const data = await resp.json();
      if (!data || !Array.isArray(data.bans)) return false;

      const next = new Map();
      const nowMs = Date.now();
      for (const entry of data.bans) {
        if (!entry || typeof entry.ip !== "string") continue;
        const canon = normalizeIp(entry.ip);
        const expMs = Number(entry.expires_at) * 1000;
        if (canon && Number.isFinite(expMs) && expMs > nowMs) {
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

  /**
   * Report zero-PII request telemetry to POST /internal/telemetry. Fails open.
   */
  async reportTelemetry({ ip, method = "GET", url = "/", status = 200, headers = {} }) {
    const canon = normalizeIp(ip);
    const verifiedToken = detectVerifiedHoneytoken({
      url,
      headers,
      hmacSecret: this.hmacSecret,
      prefixes: this.canaryPrefixes,
    });
    const payload = {
      ip: canon,
      method: String(method || "GET").toUpperCase(),
      path: sanitizeTelemetryPath(url),
      status: Number(status) || 0,
      ...(verifiedToken ? { canary_token: verifiedToken } : {}),
    };

    try {
      const resp = await this._fetch(`${this.baseUrl}/internal/telemetry`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-AgentWall-Token": this.internalToken,
        },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(this.timeoutMs),
      });
      if (!resp.ok) return { banned: false, failOpen: true };
      const data = await resp.json();
      if (data && data.banned && data.expires_at && canon) {
        this._bans.set(canon, Number(data.expires_at) * 1000);
      }
      return data;
    } catch (err) {
      if (this.onError) this.onError(err);
      return { banned: false, failOpen: true };
    }
  }

  /**
   * Express / Node http middleware:
   * - Instant O(1) in-RAM ban check (< 0.01ms)
   * - Instant cryptographic HMAC honeytoken interception (0% FP on real keys!)
   * - Non-blocking error/auth status telemetry on response finish
   */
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

      const verifiedToken = detectVerifiedHoneytoken({
        url: req.url,
        headers: req.headers,
        hmacSecret: this.hmacSecret,
        prefixes: this.canaryPrefixes,
      });
      if (verifiedToken) {
        this._bans.set(ip, Date.now() + 7 * 86400 * 1000);
        void this.reportTelemetry({
          ip,
          method: req.method,
          url: req.url,
          status: 403,
          headers: req.headers,
        });
        res.statusCode = 403;
        res.setHeader("Content-Type", "application/json");
        res.end('{"error":"forbidden"}');
        return;
      }

      res.on("finish", () => {
        if (res.statusCode >= 400 && res.statusCode < 500) {
          void this.reportTelemetry({
            ip,
            method: req.method,
            url: req.url,
            status: res.statusCode,
            headers: {},
          });
        }
      });

      next();
    };
  }
}
