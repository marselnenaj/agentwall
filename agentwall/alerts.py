"""Zero-TOCTOU DNS-pinned SSRF-safe outbound alerting and Cloudflare WAF sync.

Zero external dependencies (Python 3.10+ stdlib only).
Every outbound HTTP alert channel enforces:
- HTTPS scheme only (TLS 1.2+ with strict certificate & hostname verification)
- No embedded URL credentials
- Single DNS resolution + literal IP verification blocking loopback, RFC1918,
  link-local (cloud metadata 169.254.169.254), CGNAT, multicast, reserved,
  and unspecified ranges
- Socket connection pinned directly to the validated IP (eliminates DNS
  rebinding TOCTOU completely; TLS SNI & cert verification use original host)
- Zero redirects (any 3xx fails closed)
- Strict socket timeouts & bounded response reads
- Per-(rule, ip) cooldown deduplication
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import logging
import os
import shlex
import socket
import ssl
import subprocess
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable

from . import __version__

LOG = logging.getLogger("agentwall.alerts")

CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
TAILSCALE_ULA_NET = ipaddress.ip_network("fd7a:115c:a1e0::/48")

DEFAULT_TIMEOUT_SEC = 5.0
DEFAULT_COOLDOWN_SEC = 300.0
MAX_COOLDOWN_ENTRIES = 10000
MAX_RESPONSE_BYTES = 8192
USER_AGENT = f"AgentWall/{__version__} (+https://github.com/marselnenaj/agentwall)"

_SAFE_EXEC_ENV = {
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "LC_ALL": "C",
}


class RedirectBlockedError(RuntimeError):
    """Raised when an outbound alert target returns an HTTP 3xx redirect."""

    def __init__(self, status: int, location: str = "") -> None:
        self.status = status
        self.location = location
        super().__init__(f"Redirects are disabled (HTTP {status})")


def is_forbidden_outbound_ip(ip_str: str) -> bool:
    """Return True if an IP is loopback, private, link-local, CGNAT, multicast, or reserved."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True

    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True

    if isinstance(ip, ipaddress.IPv4Address) and ip in CGNAT_NET:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip in TAILSCALE_ULA_NET:
        return True

    return False


def resolve_and_validate_url(
    url: str,
    *,
    resolve_dns: bool = True,
    resolver: Callable[..., list[Any]] | None = None,
) -> tuple[urllib.parse.SplitResult, list[str]]:
    """Validate an outbound HTTPS URL against SSRF and return (parsed, validated_ips).

    All resolved IP addresses are verified; if ANY resolved address falls in a
    forbidden range, the entire request is rejected fail-closed.
    """
    if not url or not isinstance(url, str):
        raise ValueError("URL must be a non-empty string")

    cleaned = url.strip()
    if any(ch in cleaned for ch in ("\r", "\n", "\x00")):
        raise ValueError("Outbound URL contains forbidden control characters")

    parsed = urllib.parse.urlsplit(cleaned)

    if parsed.scheme.lower() != "https":
        raise ValueError(f"Outbound URL must use https:// (got {parsed.scheme!r})")

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Outbound URL must not contain embedded credentials")

    host = parsed.hostname
    if not host:
        raise ValueError("Outbound URL is missing a hostname")

    host_lower = host.lower().rstrip(".")
    if (
        host_lower in {"localhost", "localhost.localdomain"}
        or host_lower.endswith(".local")
        or host_lower.endswith(".internal")
    ):
        raise ValueError(f"Outbound URL host {host!r} is forbidden")

    try:
        port = parsed.port or 443
    except ValueError as exc:
        raise ValueError(f"Invalid port in outbound URL: {exc}") from exc
    if port < 1 or port > 65535:
        raise ValueError(f"Invalid port in outbound URL: {port}")

    # Literal IP check first
    try:
        ipaddress.ip_address(host)
    except ValueError:
        is_literal_ip = False
    else:
        is_literal_ip = True

    if is_literal_ip:
        if is_forbidden_outbound_ip(host):
            raise ValueError(f"Outbound URL literal IP {host!r} is in a forbidden range")
        return parsed, [host]

    if not resolve_dns:
        return parsed, []

    lookup = resolver or socket.getaddrinfo
    try:
        infos = lookup(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"DNS resolution failed for {host!r}: {exc}") from exc

    if not infos:
        raise ValueError(f"DNS resolution returned no addresses for {host!r}")

    validated_ips: list[str] = []
    for info in infos:
        sockaddr = info[4]
        resolved_ip = str(sockaddr[0])
        if "%" in resolved_ip:
            resolved_ip = resolved_ip.split("%", 1)[0]
        if is_forbidden_outbound_ip(resolved_ip):
            raise ValueError(
                f"Outbound URL host {host!r} resolved to forbidden IP {resolved_ip!r}"
            )
        if resolved_ip not in validated_ips:
            validated_ips.append(resolved_ip)

    return parsed, validated_ips


def validate_outbound_url(
    url: str,
    *,
    resolve_dns: bool = True,
    resolver: Callable[..., list[Any]] | None = None,
) -> str:
    """Strictly validate an outbound alert/webhook URL against SSRF.

    Raises ValueError on any violation.
    """
    resolve_and_validate_url(url, resolve_dns=resolve_dns, resolver=resolver)
    return url.strip()


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that connects strictly to a pre-validated IP address
    while preserving TLS SNI and strict X.509 certificate hostname verification
    for the original hostname (eliminates DNS-rebinding TOCTOU).
    """

    def __init__(
        self,
        host: str,
        port: int,
        *,
        pinned_ip: str,
        timeout: float = DEFAULT_TIMEOUT_SEC,
        context: ssl.SSLContext | None = None,
    ) -> None:
        if context is None:
            context = ssl.create_default_context()
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.check_hostname = True
            context.verify_mode = ssl.CERT_REQUIRED
        super().__init__(host=host, port=port, timeout=timeout, context=context)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)
        except Exception:
            raw_sock.close()
            raise


class CooldownTracker:
    """In-memory (optionally file-backed) per-key alert cooldown tracker."""

    def __init__(
        self,
        cooldown_sec: float = DEFAULT_COOLDOWN_SEC,
        state_file: str | Path | None = None,
    ) -> None:
        self.cooldown_sec = max(0.0, float(cooldown_sec))
        self.state_file = Path(state_file) if state_file else None
        self._seen: dict[str, float] = {}
        if self.state_file:
            self._load()

    def _load(self) -> None:
        if not self.state_file or not self.state_file.exists():
            return
        try:
            data = json.loads(self.state_file.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                now = time.time()
                self._seen = {
                    str(k): float(v)
                    for k, v in data.items()
                    if isinstance(v, (int, float)) and (now - float(v)) < self.cooldown_sec * 4
                }
        except (OSError, ValueError, TypeError):
            self._seen = {}

    def _save(self) -> None:
        if not self.state_file:
            return
        try:
            self.state_file.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.state_file.with_suffix(".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(self._seen, fh)
            os.replace(tmp, self.state_file)
        except OSError:
            pass

    def should_send(self, key: str, now: float | None = None) -> bool:
        """Return True if key is outside cooldown and record the send timestamp."""
        ts = time.time() if now is None else now
        last = self._seen.get(key)
        if last is not None and (ts - last) < self.cooldown_sec:
            return False

        if len(self._seen) >= MAX_COOLDOWN_ENTRIES:
            cutoff = ts - self.cooldown_sec
            self._seen = {k: v for k, v in self._seen.items() if v > cutoff}
            if len(self._seen) >= MAX_COOLDOWN_ENTRIES:
                oldest = sorted(self._seen.items(), key=lambda item: item[1])
                self._seen = dict(oldest[len(oldest) // 2 :])

        self._seen[key] = ts
        self._save()
        return True


def _http_request(
    url: str,
    *,
    method: str = "POST",
    data: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = DEFAULT_TIMEOUT_SEC,
    resolver: Callable[..., list[Any]] | None = None,
    connection_factory: Callable[..., http.client.HTTPSConnection] = PinnedHTTPSConnection,
) -> tuple[int, bytes]:
    """Perform a single zero-TOCTOU DNS-pinned, no-redirect HTTPS request."""
    parsed, validated_ips = resolve_and_validate_url(url, resolve_dns=True, resolver=resolver)
    if not validated_ips:
        raise ValueError("No validated IP address available for outbound request")

    host = parsed.hostname or ""
    port = parsed.port or 443
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    req_headers: dict[str, str] = {
        "Host": host if port == 443 else f"{host}:{port}",
        "User-Agent": USER_AGENT,
        "Connection": "close",
    }
    for k, v in (headers or {}).items():
        safe_k = str(k).replace("\r", "").replace("\n", "")
        safe_v = str(v).replace("\r", "").replace("\n", "")
        req_headers[safe_k] = safe_v

    conn = connection_factory(host, port, pinned_ip=validated_ips[0], timeout=timeout)
    try:
        conn.request(method, path, body=data, headers=req_headers)
        resp = conn.getresponse()
        status = int(resp.status)
        body = resp.read(MAX_RESPONSE_BYTES)
        if 300 <= status < 400:
            raise RedirectBlockedError(status, resp.getheader("Location") or "")
        return status, body
    finally:
        conn.close()


class AlertDispatcher:
    """Multi-channel SSRF-safe alert dispatcher with cooldown deduplication."""

    def __init__(
        self,
        *,
        ntfy_url: str | None = None,
        ntfy_exec: str | None = None,
        webhook_url: str | None = None,
        cf_api_token: str | None = None,
        cf_account_id: str | None = None,
        cf_list_id: str | None = None,
        cooldown_sec: float = DEFAULT_COOLDOWN_SEC,
        cooldown_state_file: str | Path | None = None,
        timeout_sec: float = DEFAULT_TIMEOUT_SEC,
    ) -> None:
        self.ntfy_url = (ntfy_url or "").strip() or None
        self.ntfy_exec = (ntfy_exec or "").strip() or None
        self.webhook_url = (webhook_url or "").strip() or None
        self.cf_api_token = (cf_api_token or "").strip() or None
        self.cf_account_id = (cf_account_id or "").strip() or None
        self.cf_list_id = (cf_list_id or "").strip() or None
        self.timeout_sec = timeout_sec
        self.cooldown = CooldownTracker(
            cooldown_sec=cooldown_sec, state_file=cooldown_state_file
        )

    @classmethod
    def from_env(cls, *, cooldown_state_file: str | Path | None = None) -> "AlertDispatcher":
        cooldown = float(os.environ.get("AGENTWALL_ALERT_COOLDOWN_SEC", str(DEFAULT_COOLDOWN_SEC)))
        return cls(
            ntfy_url=os.environ.get("AGENTWALL_NTFY_URL"),
            ntfy_exec=os.environ.get("AGENTWALL_NTFY_EXEC"),
            webhook_url=os.environ.get("AGENTWALL_WEBHOOK_URL"),
            cf_api_token=os.environ.get("AGENTWALL_CF_API_TOKEN"),
            cf_account_id=os.environ.get("AGENTWALL_CF_ACCOUNT_ID"),
            cf_list_id=os.environ.get("AGENTWALL_CF_LIST_ID"),
            cooldown_sec=cooldown,
            cooldown_state_file=cooldown_state_file,
        )

    def dispatch(
        self,
        *,
        rule: str,
        ip: str,
        severity: str,
        title: str,
        message: str,
        details: dict[str, Any] | None = None,
        push_cloudflare: bool = False,
    ) -> dict[str, Any]:
        """Deliver an alert across configured channels if outside cooldown."""
        dedupe_key = f"{rule}:{ip}"
        if not self.cooldown.should_send(dedupe_key):
            return {"sent": False, "reason": "cooldown", "key": dedupe_key}

        payload = {
            "source": "agentwall",
            "rule": rule,
            "ip": ip,
            "severity": severity,
            "title": title,
            "message": message,
            "details": details or {},
            "ts": int(time.time()),
        }

        results: dict[str, str] = {}

        if self.ntfy_url:
            results["ntfy"] = self._send_ntfy(payload)

        if self.ntfy_exec:
            results["ntfy_exec"] = self._send_ntfy_exec(payload)

        if self.webhook_url:
            results["webhook"] = self._send_webhook(payload)

        if push_cloudflare and self.cf_api_token and self.cf_account_id and self.cf_list_id:
            results["cloudflare"] = self._push_cloudflare_ip(ip=ip, rule=rule)

        return {"sent": True, "key": dedupe_key, "channels": results}

    def _send_ntfy(self, payload: dict[str, Any]) -> str:
        assert self.ntfy_url is not None
        priority = "5" if payload["severity"].upper() == "URGENT" else "4"
        tags = "rotating_light,shield" if priority == "5" else "shield"
        try:
            status, _ = _http_request(
                self.ntfy_url,
                method="POST",
                data=payload["message"].encode("utf-8"),
                headers={
                    "Title": payload["title"][:120],
                    "Priority": priority,
                    "Tags": tags,
                    "Content-Type": "text/plain; charset=utf-8",
                },
                timeout=self.timeout_sec,
            )
            return f"ok:{status}"
        except Exception as exc:
            LOG.warning("ntfy delivery failed: %s", exc)
            return f"error:{type(exc).__name__}"

    def _send_ntfy_exec(self, payload: dict[str, Any]) -> str:
        assert self.ntfy_exec is not None
        try:
            argv = shlex.split(self.ntfy_exec)
            if not argv:
                return "error:empty_command"
            exe = Path(argv[0])
            if not exe.is_absolute():
                LOG.warning("Refusing relative AGENTWALL_NTFY_EXEC path: %r", argv[0])
                return "error:relative_exec_path"
            proc = subprocess.run(
                argv,
                input=json.dumps(payload).encode("utf-8"),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                timeout=self.timeout_sec,
                env=_SAFE_EXEC_ENV,
                check=False,
            )
            if proc.returncode != 0:
                return f"error:exit_{proc.returncode}"
            return "ok"
        except Exception as exc:
            LOG.warning("ntfy_exec delivery failed: %s", exc)
            return f"error:{type(exc).__name__}"

    def _send_webhook(self, payload: dict[str, Any]) -> str:
        assert self.webhook_url is not None
        body = {
            "content": f"[{payload['severity']}] {payload['title']}: {payload['message']}",
            "text": f"[{payload['severity']}] {payload['title']}: {payload['message']}",
            "agentwall": payload,
        }
        try:
            status, _ = _http_request(
                self.webhook_url,
                method="POST",
                data=json.dumps(body).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                timeout=self.timeout_sec,
            )
            return f"ok:{status}"
        except Exception as exc:
            LOG.warning("webhook delivery failed: %s", exc)
            return f"error:{type(exc).__name__}"

    def _push_cloudflare_ip(self, *, ip: str, rule: str) -> str:
        if is_forbidden_outbound_ip(ip):
            return "skipped:non_public_ip"
        account_id = self.cf_account_id or ""
        list_id = self.cf_list_id or ""
        if not account_id.isalnum() or not list_id.isalnum():
            return "error:invalid_cf_id"

        url = (
            f"https://api.cloudflare.com/client/v4/accounts/{account_id}"
            f"/rules/lists/{list_id}/items"
        )
        body = [{"ip": ip, "comment": f"agentwall:{rule}"[:500]}]
        try:
            status, _ = _http_request(
                url,
                method="POST",
                data=json.dumps(body).encode("utf-8"),
                headers={
                    "Authorization": f"Bearer {self.cf_api_token}",
                    "Content-Type": "application/json",
                },
                timeout=self.timeout_sec,
            )
            return f"ok:{status}"
        except Exception as exc:
            LOG.warning("Cloudflare IP list push failed: %s", exc)
            return f"error:{type(exc).__name__}"
