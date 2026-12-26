"""AgentWall zero-dependency Python ASGI middleware (FastAPI, Starlette, Quart, Django ASGI).

Security invariants:
- Strict loopback-only SSRF guard (exact ipaddress.is_loopback; rejects 127.evil.com!)
- Disables HTTP 3xx redirects on all daemon calls
- Protects loopback, RFC1918, link-local, CGNAT, and Tailscale IPs from local self-banning
- Thread-safe O(1) in-RAM ban cache with compact sync (supports 50k bans well under 16 MiB)
- Bounded batched 4xx telemetry worker (prevents ThreadPoolExecutor exhaustion under 404 floods)
- Scans ALL duplicate headers with bounded candidate verification (prevents CPU DoS & masking)
"""

from __future__ import annotations

import asyncio
import base64
import collections
import hashlib
import hmac
import ipaddress
import json
import logging
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

LOG = logging.getLogger("agentwall.asgi")

DEFAULT_CANARY_PREFIXES = ("ak_live_", "sk_live_")
TOKEN_SALT_HEX_LEN = 8
TOKEN_TAG_HEX_LEN = 24
TOKEN_BODY_HEX_LEN = TOKEN_SALT_HEX_LEN + TOKEN_TAG_HEX_LEN
PER_VALUE_TOKEN_CANDIDATES = 8
MAX_TOKEN_CANDIDATES_TOTAL = 64
MAX_TOKEN_SCAN_BYTES = 4096
MAX_TELEMETRY_QUEUE = 500
MAX_LOCAL_BANS = 50000
MAX_BANS_RESPONSE_BYTES = 16 * 1024 * 1024

_OFFENSIVE_UA_MARKERS = (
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
)
_NON_BROWSER_UA_TOKENS = _OFFENSIVE_UA_MARKERS + (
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
)
_CORS_SIMPLE_CTS = frozenset({"", "text/plain", "application/x-www-form-urlencoded", "multipart/form-data"})
_CORS_POST_DESTS = frozenset({"", "empty", "document", "iframe", "frame"})

_PROTECTED_NETS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("fd7a:115c:a1e0::/48"),
    ipaddress.ip_network("fe80::/10"),
)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise urllib.error.HTTPError(req.full_url, code, f"Redirects disabled ({msg})", headers, fp)


_NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler())


def normalize_ip(raw: str | None) -> str:
    if not raw:
        return ""
    s = raw.strip()
    if s.startswith("[") and "]" in s:
        s = s[1 : s.index("]")]
    elif s.count(":") == 1 and "." in s:
        # Strip IPv4:port (matches daemon.py, Node, and Go SDKs)
        s = s.split(":", 1)[0]
    if "%" in s:
        s = s.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return ""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return str(ip)


def is_protected_ip(raw: str | None) -> bool:
    """Return True if IP is loopback/private/CGNAT/Tailscale/invalid (never locally ban)."""
    canon = normalize_ip(raw)
    if not canon:
        return True
    ip = ipaddress.ip_address(canon)
    return any(ip.version == net.version and ip in net for net in _PROTECTED_NETS)


def validate_loopback_base_url(base_url: str, *, allow_non_loopback: bool = False) -> str:
    parsed = urllib.parse.urlsplit(base_url.strip())
    if parsed.scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported AgentWall scheme: {parsed.scheme!r}")
    if parsed.username or parsed.password:
        raise ValueError("AgentWall base_url must not contain credentials")
    host = (parsed.hostname or "").lower()
    is_loopback = host == "localhost"
    if not is_loopback:
        try:
            is_loopback = ipaddress.ip_address(host).is_loopback
        except ValueError:
            is_loopback = False
    if not allow_non_loopback and not is_loopback:
        raise ValueError(f"Refusing non-loopback AgentWall base_url: {host!r}")
    return f"{parsed.scheme}://{parsed.netloc}"


def verify_honeytoken(
    candidate: str,
    *,
    hmac_secret: bytes,
    prefixes: tuple[str, ...] = DEFAULT_CANARY_PREFIXES,
) -> bool:
    if not candidate or not hmac_secret:
        return False
    for prefix in prefixes:
        if not candidate.startswith(prefix):
            continue
        body = candidate[len(prefix) :]
        if len(body) != TOKEN_BODY_HEX_LEN:
            continue
        try:
            int(body, 16)
        except ValueError:
            continue
        salt = body[:TOKEN_SALT_HEX_LEN]
        tag = body[TOKEN_SALT_HEX_LEN:]
        expected = hmac.new(
            hmac_secret,
            f"v2:verify:{prefix}:{salt}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:TOKEN_TAG_HEX_LEN]
        if hmac.compare_digest(tag, expected):
            return True
    return False


class AgentWallASGIMiddleware:
    """Zero-dependency ASGI 3.0 middleware for FastAPI, Starlette, Quart, and Django."""

    def __init__(
        self,
        app: Any,
        *,
        base_url: str = "http://127.0.0.1:8899",
        internal_token: str = "",
        hmac_secret: str | bytes = b"",
        canary_prefixes: tuple[str, ...] = DEFAULT_CANARY_PREFIXES,
        sync_interval_sec: float = 5.0,
        flush_interval_sec: float = 0.5,
        timeout_sec: float = 1.5,
        allow_non_loopback: bool = False,
        get_client_ip: Callable[[dict[str, Any]], str] | None = None,
    ) -> None:
        self.app = app
        self.base_url = validate_loopback_base_url(base_url, allow_non_loopback=allow_non_loopback)
        self.internal_token = internal_token
        self.hmac_secret = hmac_secret.encode("utf-8") if isinstance(hmac_secret, str) else hmac_secret
        self.canary_prefixes = tuple(canary_prefixes)
        self.sync_interval_sec = max(1.0, float(sync_interval_sec))
        self.flush_interval_sec = max(0.1, float(flush_interval_sec))
        self.timeout_sec = max(0.1, float(timeout_sec))
        self._get_client_ip = get_client_ip

        sorted_prefixes = sorted(self.canary_prefixes, key=len, reverse=True)
        escaped = "|".join(re.escape(p) for p in sorted_prefixes)
        self._token_re = (
            re.compile(rf"(?<![A-Za-z0-9_])(?:{escaped})[0-9a-f]{{{TOKEN_BODY_HEX_LEN}}}(?![0-9a-fA-F])")
            if escaped
            else None
        )

        self._lock = threading.Lock()
        self._bans: dict[str, float] = {}
        self._last_sync: float = 0.0
        self._sync_in_flight = False
        self._telemetry_queue: collections.deque[dict[str, Any]] = collections.deque(maxlen=MAX_TELEMETRY_QUEUE)
        self._flush_task: asyncio.Task[Any] | None = None
        self._bg_tasks: set[asyncio.Task[Any]] = set()

    def _track_task(self, task: asyncio.Task[Any]) -> None:
        self._bg_tasks.add(task)
        task.add_done_callback(self._bg_tasks.discard)

    def is_banned(self, ip: str, now: float | None = None) -> bool:
        canon = normalize_ip(ip)
        if not canon or is_protected_ip(canon):
            return False
        ts = time.time() if now is None else now
        with self._lock:
            exp = self._bans.get(canon)
            if exp is None:
                return False
            if exp <= ts:
                self._bans.pop(canon, None)
                return False
            return True

    def _set_local_ban_locked(self, ip: str, expires_at: float, now: float | None = None) -> None:
        if not ip or is_protected_ip(ip):
            return
        if ip not in self._bans and len(self._bans) >= MAX_LOCAL_BANS:
            ts = time.time() if now is None else now
            expired = [k for k, v in self._bans.items() if v <= ts]
            for k in expired:
                self._bans.pop(k, None)
            if len(self._bans) >= MAX_LOCAL_BANS:
                self._bans.pop(next(iter(self._bans)), None)
        self._bans[ip] = expires_at

    def _scan_values(self, values: list[str]) -> str | None:
        if not self._token_re:
            return None
        seen: set[str] = set()
        total_checked = 0
        for val in values:
            if not val:
                continue
            bounded = val[:MAX_TOKEN_SCAN_BYTES]
            expanded = [bounded]
            if "%" in bounded:
                expanded.append(urllib.parse.unquote_plus(bounded))
            stripped = bounded.lstrip()
            if stripped.lower().startswith("basic "):
                try:
                    dec = base64.b64decode(stripped[6:].strip()[:256], validate=False).decode("utf-8", errors="ignore")
                    if dec:
                        expanded.append(dec)
                except Exception:
                    pass
            per_val_checked = 0
            for text in expanded:
                for tok in self._token_re.findall(text):
                    if tok in seen:
                        continue
                    seen.add(tok)
                    if per_val_checked >= PER_VALUE_TOKEN_CANDIDATES or total_checked >= MAX_TOKEN_CANDIDATES_TOTAL:
                        break
                    per_val_checked += 1
                    total_checked += 1
                    if verify_honeytoken(tok, hmac_secret=self.hmac_secret, prefixes=self.canary_prefixes):
                        return tok
                if per_val_checked >= PER_VALUE_TOKEN_CANDIDATES or total_checked >= MAX_TOKEN_CANDIDATES_TOTAL:
                    break
        return None

    def _detect_verified_honeytoken_with_source(self, scope: dict[str, Any]) -> tuple[str, bool] | None:
        if not self.hmac_secret or not self._token_re:
            return None
        auth_order = (b"authorization", b"proxy-authorization", b"x-api-key", b"x-auth-token")
        url_hdrs = {b"cookie", b"referer"}
        auth_by_key: dict[bytes, list[str]] = {k: [] for k in auth_order}
        url_vals: list[str] = []
        for raw_k, raw_v in scope.get("headers", []):
            low_k = raw_k.lower()
            if low_k in auth_by_key:
                if len(auth_by_key[low_k]) < 4:
                    auth_by_key[low_k].append(raw_v.decode("latin-1", errors="ignore"))
            elif low_k in url_hdrs:
                if len(url_vals) < 8:
                    url_vals.append(raw_v.decode("latin-1", errors="ignore"))

        # Scan unforgeable auth headers in deterministic order with per-value budgets
        auth_vals: list[str] = []
        for hk in auth_order:
            auth_vals.extend(auth_by_key[hk])
        tok = self._scan_values(auth_vals)
        if tok:
            return tok, True

        qs = scope.get("query_string", b"").decode("latin-1", errors="ignore")
        path = scope.get("path", "/")
        url_vals.insert(0, f"{path}?{qs}" if qs else path)
        tok = self._scan_values(url_vals)
        if tok:
            return tok, False
        return None

    def detect_verified_honeytoken(self, scope: dict[str, Any]) -> str | None:
        res = self._detect_verified_honeytoken_with_source(scope)
        return res[0] if res else None

    @staticmethod
    def _get_telemetry_meta(scope: dict[str, Any]) -> dict[str, str]:
        meta: dict[str, str] = {}
        host = ""
        fwd_host = ""
        for raw_k, raw_v in scope.get("headers", []):
            low = raw_k.lower()
            if low == b"sec-fetch-site":
                meta["sec_fetch_site"] = raw_v.decode("latin-1", errors="ignore").strip().lower()[:64]
            elif low == b"sec-fetch-mode":
                meta["sec_fetch_mode"] = raw_v.decode("latin-1", errors="ignore").strip().lower()[:64]
            elif low == b"sec-fetch-dest":
                meta["sec_fetch_dest"] = raw_v.decode("latin-1", errors="ignore").strip().lower()[:64]
            elif low == b"content-type":
                meta["content_type"] = raw_v.decode("latin-1", errors="ignore").split(";", 1)[0].strip().lower()[:64]
            elif low == b"user-agent":
                meta["user_agent"] = raw_v.decode("latin-1", errors="ignore").strip()[:160]
            elif low == b"x-api-version":
                meta["x_api_version"] = raw_v.decode("latin-1", errors="ignore").strip()[:128]
            elif low == b"origin":
                meta["origin"] = raw_v.decode("latin-1", errors="ignore").strip()[:160]
            elif low == b"x-forwarded-host":
                fwd_host = raw_v.decode("latin-1", errors="ignore").strip()[:128]
            elif low == b"host":
                host = raw_v.decode("latin-1", errors="ignore").strip()[:128]
        if fwd_host or host:
            meta["host"] = fwd_host or host
        return meta

    @staticmethod
    def _is_browser_cross_site(method: str, meta: dict[str, str]) -> bool:
        m = method.upper()
        if m not in {"GET", "HEAD", "POST"}:
            return False
        if meta.get("sec_fetch_site") != "cross-site":
            return False
        ua_low = meta.get("user_agent", "").lower()
        if any(tok in ua_low for tok in _NON_BROWSER_UA_TOKENS):
            return False
        dest = meta.get("sec_fetch_dest", "")
        mode = meta.get("sec_fetch_mode", "")
        if not dest and not mode:
            return False
        if m == "POST":
            if dest not in _CORS_POST_DESTS:
                return False
            ct = meta.get("content_type", "")
            if ct and ct not in _CORS_SIMPLE_CTS:
                return False
        return True

    def _sync_bans_blocking(self) -> bool:
        req = urllib.request.Request(
            f"{self.base_url}/internal/bans?format=compact",
            headers={"X-AgentWall-Token": self.internal_token, "Accept": "application/json"},
            method="GET",
        )
        try:
            with _NO_REDIRECT_OPENER.open(req, timeout=self.timeout_sec) as resp:
                if resp.status != 200:
                    return False
                data = json.loads(resp.read(MAX_BANS_RESPONSE_BYTES).decode("utf-8"))
                now = time.time()
                next_bans: dict[str, float] = {}
                for item in data.get("bans", []):
                    if isinstance(item, list) and len(item) >= 2:
                        canon = normalize_ip(str(item[0]))
                        exp = float(item[1])
                    elif isinstance(item, dict):
                        canon = normalize_ip(item.get("ip"))
                        exp = float(item.get("expires_at", 0))
                    else:
                        continue
                    if canon and not is_protected_ip(canon) and exp > now:
                        next_bans[canon] = exp
                with self._lock:
                    self._bans = next_bans
                return True
        except Exception as exc:
            LOG.debug("AgentWall ban sync failed (fail-open): %s", exc)
            return False

    def _post_telemetry_batch_blocking(self, events: list[dict[str, Any]]) -> None:
        if not events:
            return
        req = urllib.request.Request(
            f"{self.base_url}/internal/telemetry",
            data=json.dumps({"events": events}).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "X-AgentWall-Token": self.internal_token,
            },
            method="POST",
        )
        try:
            with _NO_REDIRECT_OPENER.open(req, timeout=self.timeout_sec) as resp:
                if resp.status == 200:
                    res = json.loads(resp.read(262144).decode("utf-8"))
                    for r in res.get("results", []):
                        ip = normalize_ip(r.get("ip")) if isinstance(r, dict) else ""
                        if isinstance(r, dict) and r.get("banned") and r.get("expires_at") and ip and not is_protected_ip(ip):
                            with self._lock:
                                self._bans[ip] = float(r["expires_at"])
        except Exception as exc:
            LOG.debug("AgentWall telemetry flush failed (fail-open): %s", exc)

    async def sync_bans(self) -> bool:
        if self._sync_in_flight:
            return False
        self._sync_in_flight = True
        try:
            ok = await asyncio.to_thread(self._sync_bans_blocking)
            self._last_sync = time.time()
            return ok
        finally:
            self._sync_in_flight = False

    def _enqueue_telemetry(self, payload: dict[str, Any], *, immediate: bool = False) -> None:
        ip = payload.get("ip", "")
        if not ip or is_protected_ip(ip):
            return
        self._telemetry_queue.append(payload)
        if self._flush_task is None or self._flush_task.done():
            self._flush_task = asyncio.create_task(self._flush_telemetry_loop(delay=0.0 if immediate else self.flush_interval_sec))
            self._track_task(self._flush_task)

    async def _flush_telemetry_loop(self, *, delay: float | None = None) -> None:
        wait = self.flush_interval_sec if delay is None else delay
        if wait > 0:
            await asyncio.sleep(wait)
        while self._telemetry_queue:
            batch: list[dict[str, Any]] = []
            while self._telemetry_queue and len(batch) < 100:
                batch.append(self._telemetry_queue.popleft())
            await asyncio.to_thread(self._post_telemetry_batch_blocking, batch)

    def _extract_ip(self, scope: dict[str, Any]) -> str:
        if self._get_client_ip is not None:
            return normalize_ip(self._get_client_ip(scope))
        client = scope.get("client")
        if isinstance(client, (tuple, list)) and client:
            return normalize_ip(str(client[0]))
        return ""

    async def _send_403(self, send: Any) -> None:
        await send(
            {
                "type": "http.response.start",
                "status": 403,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"cache-control", b"no-store"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": b'{"error":"forbidden"}'})

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        now = time.time()
        if now - self._last_sync >= self.sync_interval_sec and not self._sync_in_flight:
            self._track_task(asyncio.create_task(self.sync_bans()))

        ip = self._extract_ip(scope)
        if self.is_banned(ip, now=now):
            await self._send_403(send)
            return

        hit = self._detect_verified_honeytoken_with_source(scope)
        if hit:
            verified_tok, via_auth_header = hit
            method = str(scope.get("method", "GET")).upper()
            meta = self._get_telemetry_meta(scope)
            cross_site = self._is_browser_cross_site(method, meta)
            if (not cross_site or via_auth_header) and ip and not is_protected_ip(ip):
                with self._lock:
                    self._set_local_ban_locked(ip, now + 7 * 86400, now=now)
                payload: dict[str, Any] = {
                    "ip": ip,
                    "method": method,
                    "path": str(scope.get("path", "/"))[:256],
                    "status": 403,
                    "canary_token": verified_tok,
                    "canary_token_via_header": via_auth_header,
                    **meta,
                }
                # Use bounded telemetry queue with immediate flush (fast ban propagation, zero thread explosion)
                self._enqueue_telemetry(payload, immediate=True)
            await self._send_403(send)
            return

        status_holder = {"code": 200}

        async def wrapped_send(message: dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                status_holder["code"] = int(message.get("status", 200))
            await send(message)

        await self.app(scope, receive, wrapped_send)

        code = status_holder["code"]
        if ip and not is_protected_ip(ip):
            meta = self._get_telemetry_meta(scope)
            ua_low = meta.get("user_agent", "").lower()
            is_offensive_ua = any(m in ua_low for m in _OFFENSIVE_UA_MARKERS)
            if (400 <= code < 500) or is_offensive_ua:
                ev: dict[str, Any] = {
                    "ip": ip,
                    "method": str(scope.get("method", "GET")).upper(),
                    "path": str(scope.get("path", "/"))[:256],
                    "status": code,
                    **meta,
                }
                self._enqueue_telemetry(ev)
