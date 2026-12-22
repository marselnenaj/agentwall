"""AgentWall zero-dependency Python ASGI middleware (FastAPI, Starlette, Quart, Django ASGI).

Features:
- Strict loopback-only SSRF guard (rejects non-loopback base_url by default)
- Sub-0.01ms O(1) in-RAM ban cache with background daemon sync
- Fail-open design (daemon outage never disrupts live API traffic)
- Constant-time HMAC-SHA256 stealth honeytoken verification (0% FP on real keys)
- Zero-PII error/auth status telemetry (strips query strings & credentials)

Usage (FastAPI / Starlette):
    from agentwall_middleware import AgentWallASGIMiddleware

    app.add_middleware(
        AgentWallASGIMiddleware,
        base_url="http://127.0.0.1:8899",
        internal_token=os.environ["AGENTWALL_INTERNAL_TOKEN"],
        hmac_secret=os.environ["AGENTWALL_HMAC_SECRET"],
        canary_prefixes=("ak_live_", "sk_live_"),
    )
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import re
import time
import urllib.parse
import urllib.request
from typing import Any, Callable

DEFAULT_CANARY_PREFIXES = ("ak_live_", "sk_live_")
TOKEN_SALT_HEX_LEN = 8
TOKEN_TAG_HEX_LEN = 24
TOKEN_BODY_HEX_LEN = TOKEN_SALT_HEX_LEN + TOKEN_TAG_HEX_LEN


def normalize_ip(raw: str | None) -> str:
    if not raw:
        return ""
    s = raw.strip()
    if s.startswith("[") and "]" in s:
        s = s[1 : s.index("]")]
    if "%" in s:
        s = s.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return ""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return str(ip)


def validate_loopback_base_url(base_url: str, *, allow_non_loopback: bool = False) -> str:
    parsed = urllib.parse.urlsplit(base_url.strip())
    if parsed.scheme not in {"http", "https"}:
        raise ValueError(f"Unsupported AgentWall scheme: {parsed.scheme!r}")
    if parsed.username or parsed.password:
        raise ValueError("AgentWall base_url must not contain credentials")
    host = (parsed.hostname or "").lower()
    is_loopback = host in {"127.0.0.1", "localhost", "::1"} or host.startswith("127.")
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
            return False
        try:
            int(body, 16)
        except ValueError:
            return False
        salt = body[:TOKEN_SALT_HEX_LEN]
        tag = body[TOKEN_SALT_HEX_LEN:]
        expected = hmac.new(
            hmac_secret,
            f"v2:verify:{prefix}:{salt}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:TOKEN_TAG_HEX_LEN]
        return hmac.compare_digest(tag, expected)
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
        self.timeout_sec = max(0.1, float(timeout_sec))
        self._get_client_ip = get_client_ip

        escaped = "|".join(re.escape(p) for p in self.canary_prefixes)
        self._token_re = re.compile(rf"(?:{escaped})[0-9a-f]{{{TOKEN_BODY_HEX_LEN}}}") if escaped else None

        self._bans: dict[str, float] = {}
        self._last_sync: float = 0.0
        self._sync_in_flight = False

    def is_banned(self, ip: str, now: float | None = None) -> bool:
        canon = normalize_ip(ip)
        if not canon:
            return False
        exp = self._bans.get(canon)
        if exp is None:
            return False
        ts = time.time() if now is None else now
        if exp <= ts:
            self._bans.pop(canon, None)
            return False
        return True

    def detect_verified_honeytoken(self, scope: dict[str, Any]) -> str | None:
        if not self.hmac_secret or not self._token_re:
            return None
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        qs = scope.get("query_string", b"").decode("latin-1", errors="ignore")
        path = scope.get("path", "/")
        candidates = (
            f"{path}?{qs}" if qs else path,
            headers.get("authorization", ""),
            headers.get("x-api-key", ""),
            headers.get("x-auth-token", ""),
            headers.get("cookie", ""),
        )
        for val in candidates:
            if not val:
                continue
            for tok in self._token_re.findall(val):
                if verify_honeytoken(tok, hmac_secret=self.hmac_secret, prefixes=self.canary_prefixes):
                    return tok
        return None

    def _sync_bans_blocking(self) -> bool:
        req = urllib.request.Request(
            f"{self.base_url}/internal/bans",
            headers={"X-AgentWall-Token": self.internal_token, "Accept": "application/json"},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                if resp.status != 200:
                    return False
                data = json.loads(resp.read(1_048_576).decode("utf-8"))
                now = time.time()
                next_bans: dict[str, float] = {}
                for item in data.get("bans", []):
                    canon = normalize_ip(item.get("ip"))
                    exp = float(item.get("expires_at", 0))
                    if canon and exp > now:
                        next_bans[canon] = exp
                self._bans = next_bans
                return True
        except Exception:
            return False

    def _report_telemetry_blocking(self, payload: dict[str, Any]) -> None:
        req = urllib.request.Request(
            f"{self.base_url}/internal/telemetry",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "X-AgentWall-Token": self.internal_token,
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                if resp.status == 200:
                    res = json.loads(resp.read(65536).decode("utf-8"))
                    if res.get("banned") and res.get("expires_at") and payload.get("ip"):
                        self._bans[payload["ip"]] = float(res["expires_at"])
        except Exception:
            pass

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
            asyncio.create_task(self.sync_bans())

        ip = self._extract_ip(scope)
        if self.is_banned(ip, now=now):
            await self._send_403(send)
            return

        verified_tok = self.detect_verified_honeytoken(scope)
        if verified_tok:
            if ip:
                self._bans[ip] = now + 7 * 86400
            payload = {
                "ip": ip,
                "method": str(scope.get("method", "GET")).upper(),
                "path": str(scope.get("path", "/"))[:256],
                "status": 403,
                "canary_token": verified_tok,
            }
            asyncio.create_task(asyncio.to_thread(self._report_telemetry_blocking, payload))
            await self._send_403(send)
            return

        status_holder = {"code": 200}

        async def wrapped_send(message: dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                status_holder["code"] = int(message.get("status", 200))
            await send(message)

        await self.app(scope, receive, wrapped_send)

        code = status_holder["code"]
        if 400 <= code < 500 and ip:
            payload = {
                "ip": ip,
                "method": str(scope.get("method", "GET")).upper(),
                "path": str(scope.get("path", "/"))[:256],
                "status": code,
            }
            asyncio.create_task(asyncio.to_thread(self._report_telemetry_blocking, payload))
