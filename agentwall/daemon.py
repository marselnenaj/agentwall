"""AgentWall defensive firewall, stealth self-verifying HMAC honeytoken engine,
multi-window & distributed-subnet behavioral anti-recon detector,
tamper-evident rotating audit log, and self-DoS-proof passive LLM tarpit.

Zero external dependencies (Python 3.10+ stdlib only).
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import collections
import ctypes
import dataclasses
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import posixpath
import queue
import re
import secrets
import signal
import sqlite3
import stat
import sys
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any

from . import __version__
from .alerts import (
    AlertDispatcher,
    CGNAT_NET,
    TAILSCALE_ULA_NET,
    validate_outbound_url,
)

__all__ = [
    "AGENT_UA_BURST_THRESHOLD",
    "AgentWallConfig",
    "AgentWallEngine",
    "AgentWallServer",
    "BAN_DURATION_AGENT_UA_SEC",
    "BAN_DURATION_AUTH_BURST_SEC",
    "BAN_DURATION_CANARY_SEC",
    "BAN_DURATION_CANARY_SWEEP_SEC",
    "BAN_DURATION_ENTROPY_SEC",
    "BAN_DURATION_EXPLOIT_SEC",
    "BAN_DURATION_HOST_FANOUT_SEC",
    "BAN_DURATION_MULTI_STAGE_SEC",
    "BAN_DURATION_SUBNET_SEC",
    "CANARY_PROFILES",
    "CANARY_PROBE_BAN_THRESHOLD",
    "DEFAULT_CANARY_PATHS",
    "DEFAULT_CANARY_PREFIX",
    "DEFAULT_CANARY_PROFILE",
    "DEFAULT_CANARY_SECONDARY_PREFIX",
    "DEFAULT_LURE_PREFIX",
    "HOST_FANOUT_THRESHOLD",
    "HashChainedAuditLog",
    "MAX_CONNECTIONS",
    "MAX_TARPIT_SLOTS",
    "MULTI_STAGE_AUTH_THRESHOLD",
    "MULTI_STAGE_ENUM_THRESHOLD",
    "POLICY_VERSION",
    "SPARSE_CANARY_BUNDLES",
    "VALID_CANARY_PROFILES",
    "detect_agent_ua_signals",
    "detect_exploit_signals",
    "is_loopback_host",
    "is_protected_ip",
    "normalize_ip",
    "normalize_lure_prefix",
    "subnet_key_for_ip",
    "validate_outbound_url",
]

LOG = logging.getLogger("agentwall.daemon")

POLICY_VERSION = "2026.12.2"

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8899
MAX_CONNECTIONS = 256          # Dedicated capacity for /internal/* and /health
MAX_TRAP_CONNECTIONS = 64      # Isolated pool so /trap/* can NEVER starve /internal/check
MAX_TARPIT_SLOTS = 48
MAX_TARPIT_PER_IP = 4          # Per-IP tarpit cap prevents a single IP exhausting the pool
DEFAULT_TARPIT_DURATION_SEC = 5.0
DEFAULT_TARPIT_CHUNKS = 10

BAN_DURATION_CANARY_SEC = 7 * 86400        # 7 days
BAN_DURATION_ENTROPY_SEC = 24 * 3600       # 24 hours
BAN_DURATION_AUTH_BURST_SEC = 6 * 3600     # 6 hours
BAN_DURATION_EXPLOIT_SEC = 24 * 3600       # 24 hours
BAN_DURATION_SUBNET_SEC = 6 * 3600         # 6 hours
BAN_DURATION_MULTI_STAGE_SEC = 24 * 3600   # 24 hours
BAN_DURATION_CANARY_SWEEP_SEC = 24 * 3600  # 24 hours
BAN_DURATION_AGENT_UA_SEC = 24 * 3600      # 24 hours
BAN_DURATION_HOST_FANOUT_SEC = 12 * 3600   # 12 hours

WINDOW_SEC = 60.0
SLOW_WINDOW_SEC = 600.0
ENTROPY_THRESHOLD = 15
SLOW_ENTROPY_THRESHOLD = 40
AUTH_BURST_THRESHOLD = 25
EXPLOIT_HIT_POINTS = 5
EXPLOIT_BAN_POINTS = 10
SLOW_EXPLOIT_THRESHOLD = 3
SUBNET_RECON_THRESHOLD = 40
SUBNET_MIN_DISTINCT_IPS = 4
SUBNET_PEER_MIN_PATHS = 3
MULTI_STAGE_ENUM_THRESHOLD = 5
MULTI_STAGE_AUTH_THRESHOLD = 3
CANARY_PROBE_BAN_THRESHOLD = 4
HOST_FANOUT_THRESHOLD = 12
AGENT_UA_BURST_THRESHOLD = 3

MAX_HEADER_BYTES = 16384
MAX_BODY_BYTES = 65536
HEADER_TIMEOUT_SEC = 2.0
BODY_TIMEOUT_SEC = 2.0
MAX_TRACKED_IPS = 20000
MAX_TRACKED_SUBNETS = 5000
MAX_ACTIVE_BANS = 50000
MAX_ISSUED_CANARIES = 50000
MAX_TOKEN_CANDIDATES = 16
MAX_TOKEN_CANDIDATES_PER_VALUE = 8
MAX_TOKEN_CANDIDATES_TOTAL = 64
MAX_TOKEN_SCAN_BYTES = 4096
MAX_AUDIT_LOG_BYTES = 20 * 1024 * 1024  # 20 MiB per rotated audit segment
MAX_AUDIT_ROTATED_FILES = 5
MAX_ALERT_QUEUE = 256
ALERT_WORKERS = 2

DEFAULT_CANARY_PREFIX = "ak_live_"
DEFAULT_CANARY_SECONDARY_PREFIX = "sk_live_"
DEFAULT_CANARY_PROFILE = "sparse"
DEFAULT_LURE_PREFIX = "/_ops/v2/"
TOKEN_SALT_HEX_LEN = 8
TOKEN_TAG_HEX_LEN = 24
TOKEN_BODY_HEX_LEN = TOKEN_SALT_HEX_LEN + TOKEN_TAG_HEX_LEN  # 32 hex chars

_VALID_PREFIX_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{2,23}_$")
_VALID_LURE_RE = re.compile(r"^/[A-Za-z0-9/_-]{2,64}/$")
_VALID_METHOD_RE = re.compile(r"^[A-Z]{2,16}$")
_VALID_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,64}$")

MAX_ERROR_PATHS_PER_IP = 128
MAX_SUBNET_EVENTS = 512
MAX_RECENT_CANARIES = 4096
RECENT_CANARY_TTL_SEC = 3600.0
WRITE_DRAIN_TIMEOUT_SEC = 2.0

DEFAULT_CANARY_PATHS: frozenset[str] = frozenset(
    {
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
    }
)

# Anti-honeypot-detection stack profiles: expose at most ONE sensitive artifact family
# per host so automated honeypot classifiers (which flag "kitchen-sink" targets serving
# .env + .git + .sql + wp-login + actuator simultaneously) stay below their alert cutoff.
# Inactive canary paths return realistic 404 Not Found while still feeding behavioral recon.
CANARY_PROFILES: dict[str, frozenset[str]] = {
    "all": DEFAULT_CANARY_PATHS,
    "node": frozenset({"/.env", "/swagger-internal.json", "/api/debug/config"}),
    "python": frozenset({"/.env", "/swagger-internal.json", "/api/debug/config"}),
    "go": frozenset({"/.env", "/swagger-internal.json", "/api/debug/config"}),
    "java": frozenset({"/actuator/env", "/actuator/heapdump", "/swagger-internal.json"}),
    "php": frozenset({"/.env", "/wp-login.php", "/xmlrpc.php", "/phpinfo.php"}),
    "ops": frozenset({"/swagger-internal.json", "/api/debug/config"}),
}

# Deterministic per-host stealth bundles used by canary_profile="sparse".
# Every bundle exposes at most ONE sensitive artifact family (credential OR source OR backup OR ops).
SPARSE_CANARY_BUNDLES: tuple[frozenset[str], ...] = (
    frozenset({"/.env", "/swagger-internal.json"}),
    frozenset({"/.git/head", "/.git/config", "/swagger-internal.json"}),
    frozenset({"/backup.sql", "/api/debug/config"}),
    frozenset({"/api/debug/config", "/swagger-internal.json", "/actuator/env"}),
)

VALID_CANARY_PROFILES: frozenset[str] = frozenset(CANARY_PROFILES.keys()) | {"sparse"}

BASE_SUSPICIOUS_METHODS: frozenset[str] = frozenset({"TRACE", "CONNECT", "TRACK", "DEBUG"})
WEBDAV_METHODS: frozenset[str] = frozenset({"PROPFIND", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK"})

EXPLOIT_PATTERNS: tuple[str, ...] = (
    "../",
    "..\\",
    "%2e%2e",
    "${jndi:",
    "${env:",
    "{{7*7}}",
    "${7*7}",
    "__class__.__mro__",
    "__subclasses__",
    "union select",
    "union all select",
    "information_schema",
    "<script",
    "/etc/passwd",
    "/etc/shadow",
    "/proc/self/environ",
    "/proc/self/cmdline",
    "169.254.169.254",
    "metadata.google.internal",
    "100.100.100.200",  # Alibaba Cloud IMDS  # leak-guard:allow
    "php://",
    "expect://",
    "data://text/html",
    "file:///etc/",
    "<!entity",
    "$(whoami)",
    "`whoami`",
    "waitfor delay",
)

# Word-bounded exploit regexes (defeats false positives like "edwin.initial" or "/docs?q=sleep(x)")
_BOUNDED_EXPLOIT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("win.ini", re.compile(r"\bwin\.ini\b")),
    ("pg_sleep(", re.compile(r"\bpg_sleep\s*\(")),
    ("extractvalue(", re.compile(r"\bextractvalue\s*\(")),
    ("benchmark(", re.compile(r"\bbenchmark\s*\(")),
    ("sleep(", re.compile(r"\bsleep\s*\(\s*\d")),
)

# Unambiguous exploit signals that always fail closed (403 blocked_only) even before ban threshold
_HIGH_CONFIDENCE_EXPLOIT_PREFIXES: tuple[str, ...] = (
    "method:TRACE",
    "method:CONNECT",
    "method:DEBUG",
    "pattern:${jndi:",
    "pattern:${env:",
    "pattern:/etc/shadow",
    "pattern:/proc/self/environ",
    "pattern:/proc/self/cmdline",
    "pattern:file:///etc/",
    "pattern:<!entity",
    "pattern:$(whoami)",
    "pattern:`whoami`",
    "pattern:union select",
    "pattern:union all select",
    "hdr:",
)

# High-confidence injection markers checked inside bounded request headers (Log4Shell, SSTI, SSRF, XXE).
HEADER_EXPLOIT_PATTERNS: tuple[str, ...] = (
    "${jndi:",
    "${env:",
    "{{7*7}}",
    "__class__.__mro__",
    "__subclasses__",
    "169.254.169.254",
    "metadata.google.internal",
    "/etc/passwd",
    "<!entity",
    "$(whoami)",
)

# Referer intentionally excluded: same-origin security docs/blog URLs otherwise self-ban readers
HEADER_EXPLOIT_FIELDS: tuple[str, ...] = (
    "user-agent",
    "origin",
    "x-api-version",
    "x-forwarded-for",
)

# Strictly unambiguous offensive autonomous agent / vulnerability scanner User-Agent markers.
# Never includes standard browsers, curl, HTTP SDKs, or legitimate search/AI crawlers.
EXCLUSIVE_AGENT_UA_PREFIXES: tuple[str, ...] = (
    "artex-enrich/",
    "norma/",
)

OFFENSIVE_AGENT_UA_TOKENS: tuple[str, ...] = (
    "artex-enrich/",
    "norma/",
    "cyberstrike",
    "sqlmap",
    "nuclei",
    "nikto",
    "ffuf",
    "gobuster",
    "feroxbuster",
    "dirsearch",
    "wpscan",
    "dalfox",
    "acunetix",
    "masscan",
    "zgrab",
    "jaeles",
    "thc-hydra",
    "nessus",
    "openvas",
    "havij",
    "commix",
    "xsstrike",
)

# Word-bounded Hydra check so legitimate clients like Ory-Hydra/2.2.0 or dehydrated/0.7.1 never match
_HYDRA_UA_RE = re.compile(r"(?:^|[\s;(])hydra(?:/|\s|$)")

_NON_BROWSER_UA_TOKENS: tuple[str, ...] = (
    "curl/",
    "wget/",
    "python-requests",
    "python-urllib",
    "python/",
    "go-http-client",
    "httpx",
    "aiohttp",
    "libwww-perl",
    "scrapy",
    "okhttp",
    "axios/",
    "undici",
    "node-fetch",
    "java/",
    "ruby",
    "php/",
)

_CORS_SIMPLE_CONTENT_TYPES: frozenset[str] = frozenset(
    {"", "text/plain", "application/x-www-form-urlencoded", "multipart/form-data"}
)
_CORS_POST_DESTS: frozenset[str] = frozenset({"", "empty", "document", "iframe", "frame"})
_BENIGN_FANOUT_PATHS: frozenset[str] = frozenset(
    {"/favicon.ico", "/robots.txt", "/apple-touch-icon.png", "/manifest.json", "/sitemap.xml"}
)
_HIGH_PRIORITY_BAN_RULES: frozenset[str] = frozenset(
    {"honeytoken_reuse", "honeytoken_origin", "canary_lure_followed"}
)

ERROR_ENTROPY_STATUSES: frozenset[int] = frozenset({400, 401, 403, 404, 405})
NON_AUTH_ERROR_STATUSES: frozenset[int] = frozenset({400, 404, 405})
AUTH_BURST_STATUSES: frozenset[int] = frozenset({401, 403})

PROTECTED_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    CGNAT_NET,           # 100.64.0.0/10 (Tailscale & CGNAT)
    ipaddress.ip_network("fc00::/7"),  # IPv6 ULA (incl. Tailscale fd7a:115c:a1e0::/48)
    ipaddress.ip_network("fe80::/10"),
)


def is_loopback_host(host: str) -> bool:
    """Return True iff host resolves strictly to loopback."""
    h = host.strip().lower()
    if h == "localhost":
        return True
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def normalize_ip(raw: str | None) -> str | None:
    """Parse and canonicalize an IPv4/IPv6 string (stripping brackets/ports/scope/v4-mapped)."""
    if not raw:
        return None
    s = raw.strip()
    if not s:
        return None
    if s.startswith("["):
        end = s.find("]")
        if end != -1:
            s = s[1:end]
    elif s.count(":") == 1 and "." in s:
        s = s.split(":", 1)[0]
    if "%" in s:
        s = s.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return str(ip)


def subnet_key_for_ip(ip_str: str) -> str | None:
    """Return /24 (IPv4) or /64 (IPv6) aggregation subnet key for distributed recon tracking."""
    canon = normalize_ip(ip_str)
    if not canon:
        return None
    ip = ipaddress.ip_address(canon)
    if isinstance(ip, ipaddress.IPv4Address):
        return str(ipaddress.ip_network(f"{canon}/24", strict=False))
    return str(ipaddress.ip_network(f"{canon}/64", strict=False))


def is_protected_ip(
    ip_str: str,
    extra_networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (),
) -> bool:
    """Return True if IP must never be banned (loopback, RFC1918, Tailscale, allowlist)."""
    canon = normalize_ip(ip_str)
    if canon is None:
        return True
    ip = ipaddress.ip_address(canon)
    for net in PROTECTED_NETWORKS:
        if ip.version == net.version and ip in net:
            return True
    for net in extra_networks:
        if ip.version == net.version and ip in net:
            return True
    return False


def parse_extra_cidrs(raw: str | None) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    if not raw:
        return ()
    for part in raw.split(","):
        p = part.strip()
        if not p:
            continue
        try:
            nets.append(ipaddress.ip_network(p, strict=False))
        except ValueError:
            LOG.warning("Ignoring invalid CIDR: %r", p)
    return tuple(nets)


def parse_extra_paths(raw: str | None) -> frozenset[str]:
    if not raw or not raw.strip():
        return frozenset()
    out: set[str] = set()
    for part in raw.split(","):
        p = part.strip()
        if p and p.startswith("/"):
            clean = re.sub(r"/{2,}", "/", p.split("?", 1)[0])
            if len(clean) > 1:
                clean = clean.rstrip("/") or "/"
            out.add(clean.lower())
    return frozenset(out)


def normalize_lure_prefix(raw: str | None) -> str:
    val = (raw or DEFAULT_LURE_PREFIX).strip()
    if not val.startswith("/"):
        val = "/" + val
    if not val.endswith("/"):
        val = val + "/"
    val = re.sub(r"/{2,}", "/", val)
    if not _VALID_LURE_RE.match(val) or ".." in val:
        raise ValueError(
            f"Invalid lure_prefix {raw!r} (must match ^/[A-Za-z0-9/_-]{{2,64}}/$ and not contain '..')"
        )
    return val


def detect_agent_ua_signals(
    headers: dict[str, str] | None,
    *,
    headers_multi: dict[str, list[str]] | None = None,
) -> tuple[list[str], bool]:
    """Detect unambiguous offensive autonomous agent / scanner User-Agent fingerprints.

    Scans ALL duplicate User-Agent header values (prevents duplicate-header masking).
    Never flags normal browsers, curl, standard HTTP SDKs, Ory-Hydra, dehydrated, or search crawlers.
    """
    ua_values: list[str] = []
    if headers_multi and "user-agent" in headers_multi:
        ua_values = [str(v) for v in headers_multi["user-agent"][:8] if v]
    elif headers:
        v = headers.get("user-agent") or headers.get("User-Agent")
        if v:
            ua_values = [str(v)]
    if not ua_values:
        return [], False

    signals: list[str] = []
    seen: set[str] = set()
    exclusive = False
    for raw in ua_values:
        ua_raw = raw[:256].strip().lower()
        if not ua_raw:
            continue
        if not exclusive:
            for pref in EXCLUSIVE_AGENT_UA_PREFIXES:
                if ua_raw.startswith(pref):
                    exclusive = True
                    break
        for tok in OFFENSIVE_AGENT_UA_TOKENS:
            if tok in ua_raw:
                sig = f"ua:{tok}"
                if sig not in seen:
                    seen.add(sig)
                    signals.append(sig)
                    if len(signals) >= 3:
                        return signals, exclusive
        if len(signals) < 3 and "ua:thc-hydra" not in seen and "ua:hydra" not in seen:
            if _HYDRA_UA_RE.search(ua_raw):
                seen.add("ua:hydra")
                signals.append("ua:hydra")
    return signals, exclusive


def detect_exploit_signals(
    method: str,
    raw_target: str,
    headers: dict[str, str] | None = None,
    *,
    headers_multi: dict[str, list[str]] | None = None,
    allow_webdav: bool = False,
) -> list[str]:
    """Return list of exploit / suspicious method / header-injection signal names."""
    signals: list[str] = []
    m = (method or "GET").upper()
    suspicious = BASE_SUSPICIOUS_METHODS if allow_webdav else (BASE_SUSPICIOUS_METHODS | WEBDAV_METHODS)
    if m in suspicious:
        signals.append(f"method:{m}")

    raw_lower = (raw_target or "")[:2048].lower()
    decoded_lower = urllib.parse.unquote_plus(raw_lower)
    double_decoded = urllib.parse.unquote_plus(decoded_lower)
    candidates = (raw_lower, decoded_lower, double_decoded)

    for pattern in EXPLOIT_PATTERNS:
        if any(pattern in c for c in candidates):
            signals.append(f"pattern:{pattern}")
    for pat_name, pat_re in _BOUNDED_EXPLOIT_PATTERNS:
        if any(pat_re.search(c) for c in candidates):
            signals.append(f"pattern:{pat_name}")

    if headers or headers_multi:
        seen_hdr_pats: set[str] = set()
        low_hdrs = {k.lower(): str(v) for k, v in (headers or {}).items()} if headers else {}
        for field in HEADER_EXPLOIT_FIELDS:
            vals: list[str] = []
            if headers_multi and field in headers_multi:
                vals = [str(v) for v in headers_multi[field][:8] if v]
            elif low_hdrs.get(field):
                vals = [low_hdrs[field]]
            for val in vals:
                low = val[:1024].lower()
                for pat in HEADER_EXPLOIT_PATTERNS:
                    if pat not in seen_hdr_pats and pat in low:
                        seen_hdr_pats.add(pat)
                        signals.append(f"hdr:{field}:{pat}")

    return signals


def _normalize_host_key(raw_host: str | None) -> str:
    if not raw_host:
        return ""
    h = str(raw_host).strip().lower()[:128]
    if not h:
        return ""
    if h.startswith("["):
        end = h.find("]")
        h = h[1:end] if end != -1 else h
    elif ":" in h:
        h = h.split(":", 1)[0]
    h = re.sub(r"[^a-z0-9._-]", "", h)
    return h[:128]


def normalize_error_path(raw_target: str) -> str:
    """Normalize a request path for distinct-path entropy counting."""
    path = raw_target.split("?", 1)[0].strip() or "/"
    path = re.sub(r"/{2,}", "/", path)
    return path[:256]


def _is_cross_site_get_or_head(
    method: str,
    headers: dict[str, str] | None,
    *,
    ua_signals: list[str] | None = None,
) -> bool:
    """Detect browser-triggered cross-site CORS-simple requests (GET/HEAD and CORS-simple POST)
    requiring browser Fetch Metadata and a non-CLI User-Agent."""
    if ua_signals:
        return False
    m = (method or "GET").upper()
    if m not in {"GET", "HEAD", "POST"}:
        return False
    if not headers:
        return False
    site = (headers.get("sec-fetch-site") or "").strip().lower()
    if site != "cross-site":
        return False
    ua_low = (headers.get("user-agent") or "").strip().lower()
    if any(tok in ua_low for tok in _NON_BROWSER_UA_TOKENS):
        return False
    dest = (headers.get("sec-fetch-dest") or "").strip().lower()
    mode = (headers.get("sec-fetch-mode") or "").strip().lower()
    # Browsers supporting Fetch Metadata always emit Sec-Fetch-Dest/Sec-Fetch-Mode alongside Sec-Fetch-Site
    if not dest and not mode:
        return False
    if m == "POST":
        # Browser CORS-simple POST (sendBeacon / fetch no-cors / <form>) never uses image/script dest or JSON CT
        if dest not in _CORS_POST_DESTS:
            return False
        ct = (headers.get("content-type") or "").split(";", 1)[0].strip().lower()
        if ct and ct not in _CORS_SIMPLE_CONTENT_TYPES:
            return False
    return True


@dataclasses.dataclass
class AgentWallConfig:
    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    allow_non_loopback: bool = False
    db_path: str = "/var/lib/agentwall/agentwall.db"
    hmac_secret: bytes = b""
    internal_token: str = ""
    internal_token_previous: str = ""
    max_connections: int = MAX_CONNECTIONS
    max_trap_connections: int = MAX_TRAP_CONNECTIONS
    max_tarpit_slots: int = MAX_TARPIT_SLOTS
    tarpit_duration_sec: float = DEFAULT_TARPIT_DURATION_SEC
    tarpit_chunks: int = DEFAULT_TARPIT_CHUNKS
    allowlist_cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    trusted_proxy_cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    # Strictly honor ONLY this header by default (prevents fallback spoofing); set "auto" for legacy chain
    client_ip_header: str = "x-agentwall-client-ip"
    allow_unauthenticated_check: bool = False
    require_trap_token: bool = False
    allow_webdav_methods: bool = False
    # Configurable stealth deception parameters
    canary_prefix: str = DEFAULT_CANARY_PREFIX
    canary_secondary_prefix: str = DEFAULT_CANARY_SECONDARY_PREFIX
    canary_profile: str = DEFAULT_CANARY_PROFILE
    lure_prefix: str = DEFAULT_LURE_PREFIX
    lure_prefix_previous: str = ""
    extra_canary_paths: frozenset[str] = frozenset()
    # Configurable multi-window, multi-stage & distributed behavioral thresholds
    window_sec: float = WINDOW_SEC
    slow_window_sec: float = SLOW_WINDOW_SEC
    entropy_threshold: int = ENTROPY_THRESHOLD
    slow_entropy_threshold: int = SLOW_ENTROPY_THRESHOLD
    auth_burst_threshold: int = AUTH_BURST_THRESHOLD
    exploit_ban_points: int = EXPLOIT_BAN_POINTS
    slow_exploit_threshold: int = SLOW_EXPLOIT_THRESHOLD
    subnet_recon_threshold: int = SUBNET_RECON_THRESHOLD
    subnet_min_distinct_ips: int = SUBNET_MIN_DISTINCT_IPS
    multi_stage_enum_threshold: int = MULTI_STAGE_ENUM_THRESHOLD
    multi_stage_auth_threshold: int = MULTI_STAGE_AUTH_THRESHOLD
    canary_probe_ban_threshold: int = CANARY_PROBE_BAN_THRESHOLD
    host_fanout_threshold: int = HOST_FANOUT_THRESHOLD
    agent_ua_burst_threshold: int = AGENT_UA_BURST_THRESHOLD
    strict_agent_ua_ban: bool = False
    threshold_jitter: int = 0
    audit_log_path: str | None = None
    audit_max_bytes: int = MAX_AUDIT_LOG_BYTES

    def validate(self) -> None:
        if not self.allow_non_loopback and not is_loopback_host(self.host):
            raise ValueError(
                f"Refusing to bind non-loopback host {self.host!r} without --allow-non-loopback"
            )
        if self.port < 0 or self.port > 65535:
            raise ValueError(f"Invalid port: {self.port}")
        if self.max_tarpit_slots < 1:
            raise ValueError("max_tarpit_slots must be >= 1")
        if self.max_connections < 1 or self.max_trap_connections < 1:
            raise ValueError("max_connections and max_trap_connections must be >= 1")
        if not _VALID_PREFIX_RE.match(self.canary_prefix):
            raise ValueError(
                f"Invalid canary_prefix {self.canary_prefix!r} (expected e.g. 'ak_live_')"
            )
        if not _VALID_PREFIX_RE.match(self.canary_secondary_prefix):
            raise ValueError(
                f"Invalid canary_secondary_prefix {self.canary_secondary_prefix!r} (expected e.g. 'sk_live_')"
            )
        prof = (self.canary_profile or DEFAULT_CANARY_PROFILE).strip().lower()
        if prof not in VALID_CANARY_PROFILES:
            raise ValueError(
                f"Invalid canary_profile {self.canary_profile!r} (expected one of {sorted(VALID_CANARY_PROFILES)})"
            )
        self.canary_profile = prof
        self.lure_prefix = normalize_lure_prefix(self.lure_prefix)
        if self.lure_prefix_previous:
            self.lure_prefix_previous = normalize_lure_prefix(self.lure_prefix_previous)
        if self.threshold_jitter < 0:
            raise ValueError("threshold_jitter must be >= 0")
        hdr = (self.client_ip_header or "x-agentwall-client-ip").strip().lower()
        if hdr != "auto" and not _VALID_HEADER_NAME_RE.match(hdr):
            raise ValueError(f"Invalid client_ip_header: {self.client_ip_header!r}")
        self.client_ip_header = hdr


def _hkdf_sha256(ikm: bytes, info: bytes, length: int = 32, salt: bytes = b"") -> bytes:
    """RFC 5869 HKDF-SHA256 for strict cryptographic domain separation (zero dependencies)."""
    prk = hmac.new(salt if salt else b"\x00" * 32, ikm, hashlib.sha256).digest()
    out = bytearray()
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes((counter,)), hashlib.sha256).digest()
        out.extend(t)
        counter += 1
    return bytes(out[:length])


def _ct_secret_equal(presented: bytes, expected: bytes, blinding_key: bytes) -> bool:
    """Length-hiding constant-time secret comparison via per-process HMAC-SHA256 blinding.

    Prevents CPython's hmac.compare_digest() from leaking the secret byte length on
    mismatch and eliminates short-circuit timing differences.
    """
    d_pres = hmac.new(blinding_key, presented, hashlib.sha256).digest()
    d_exp = hmac.new(blinding_key, expected, hashlib.sha256).digest()
    return hmac.compare_digest(d_pres, d_exp)


def harden_process_crypto() -> dict[str, bool]:
    """Apply Linux kernel-level process hardening for secret-bearing daemons:
    - PR_SET_DUMPABLE=0 (blocks ptrace attachment and core dumps)
    - PR_SET_SPECULATION_CTRL(PR_SPEC_STORE_BYPASS, PR_SPEC_FORCE_DISABLE) (SSBD)
    - PR_SET_SPECULATION_CTRL(PR_SPEC_INDIRECT_BRANCH, PR_SPEC_FORCE_DISABLE) (Spectre v2)
    Gracefully returns False per flag on non-Linux or unsupported kernels.
    """
    status = {"non_dumpable": False, "ssbd": False, "indirect_branch": False}
    if sys.platform != "linux":
        return status
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        # PR_SET_DUMPABLE = 4
        if libc.prctl(4, 0, 0, 0, 0) == 0:
            status["non_dumpable"] = True
        # PR_SET_SPECULATION_CTRL = 53; PR_SPEC_STORE_BYPASS = 0; PR_SPEC_FORCE_DISABLE = 8
        if libc.prctl(53, 0, 8, 0, 0) == 0 or libc.prctl(53, 0, 4, 0, 0) == 0:
            status["ssbd"] = True
        # PR_SPEC_INDIRECT_BRANCH = 1; PR_SPEC_FORCE_DISABLE = 8 (fallback PR_SPEC_DISABLE = 4)
        if libc.prctl(53, 1, 8, 0, 0) == 0 or libc.prctl(53, 1, 4, 0, 0) == 0:
            status["indirect_branch"] = True
    except OSError:
        pass
    return status


def _load_or_create_hmac_secret(db_path: str, env_secret: str | None) -> bytes:
    if env_secret and env_secret.strip():
        return env_secret.strip().encode("utf-8")
    if db_path == ":memory:":
        return secrets.token_bytes(32)
    key_path = Path(db_path).parent / "hmac.key"
    if key_path.exists():
        try:
            rfd = os.open(key_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            try:
                st = os.fstat(rfd)
                if not stat.S_ISREG(st.st_mode):
                    raise OSError("hmac.key is not a regular file")
                with os.fdopen(rfd, "rb") as rfh:
                    data = rfh.read(4096).strip()
            except Exception:
                try:
                    os.close(rfd)
                except OSError:
                    pass
                raise
            if len(data) >= 16:
                return data
        except OSError as exc:
            LOG.warning("Ignoring unreadable/untrusted hmac.key (%s); generating new key", exc)
    key_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    secret = secrets.token_hex(32).encode("ascii")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(key_path, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(secret)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    return secret


class HashChainedAuditLog:
    """Append-only, size-bounded rotating SHA-256 hash-chained JSONL audit log."""

    GENESIS_HASH = "0" * 64

    def __init__(
        self,
        path: str | Path,
        max_bytes: int = MAX_AUDIT_LOG_BYTES,
        max_rotated: int = MAX_AUDIT_ROTATED_FILES,
    ) -> None:
        self.path = Path(path)
        self.max_bytes = max(4096, int(max_bytes))
        self.max_rotated = max(1, int(max_rotated))
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._last_hash = self._recover_last_hash()

    def _recover_last_hash(self) -> str:
        """O(1) tail seek from EOF to recover the last hash without reading the full file.
        Quarantines corrupted non-empty files instead of silently resetting mid-file."""
        if not self.path.exists() or self.path.is_symlink():
            return self.GENESIS_HASH
        try:
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(self.path, flags)
            with os.fdopen(fd, "rb") as fh:
                fh.seek(0, os.SEEK_END)
                size = fh.tell()
                if size == 0:
                    return self.GENESIS_HASH
                read_len = min(size, 16384)
                fh.seek(size - read_len, os.SEEK_SET)
                chunk = fh.read(read_len).decode("utf-8", errors="replace")
            lines = [ln for ln in chunk.splitlines() if ln.strip()]
            if not lines:
                return self.GENESIS_HASH
            rec = json.loads(lines[-1])
            h = rec.get("sha256")
            if isinstance(h, str) and len(h) == 64:
                return h
        except (OSError, ValueError) as exc:
            LOG.error("Audit log tail corrupted (%s); quarantining %s", exc, self.path)
        else:
            LOG.error("Audit log tail missing valid sha256; quarantining %s", self.path)
        try:
            quarantined = self.path.with_name(f"{self.path.name}.corrupt.{int(time.time())}")
            os.replace(self.path, quarantined)
        except OSError as exc:
            LOG.error("Failed to quarantine corrupted audit log: %s", exc)
        return self.GENESIS_HASH

    def _rotate_if_needed_locked(self) -> None:
        if not self.path.exists() or self.path.is_symlink():
            return
        try:
            if self.path.stat().st_size >= self.max_bytes:
                # Shift multi-segment archive (.4 -> .5, ..., .1 -> .2) so ban storms keep history
                for idx in range(self.max_rotated - 1, 0, -1):
                    src = self.path.with_name(f"{self.path.name}.{idx}")
                    dst = self.path.with_name(f"{self.path.name}.{idx + 1}")
                    if src.exists() and not src.is_symlink():
                        os.replace(src, dst)
                rotated = self.path.with_name(f"{self.path.name}.1")
                os.replace(self.path, rotated)
                # Keep chain continuity into new segment via GENESIS_HASH + prev_segment_sha256
                prev_seg_hash = self._last_hash
                self._last_hash = self.GENESIS_HASH
                self._append_locked({"event": "log_rotated", "prev_segment_sha256": prev_seg_hash})
        except OSError as exc:
            LOG.warning("Audit log rotation failed: %s", exc)

    def _append_locked(self, event: dict[str, Any]) -> str:
        payload = {
            "ts": int(time.time()),
            "prev_sha256": self._last_hash,
            **event,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = hashlib.sha256(canonical).hexdigest()
        payload["sha256"] = digest
        line = json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n"
        try:
            if self.path.is_symlink():
                LOG.warning("Refusing symlinked audit log: %s", self.path)
                return digest
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(self.path, flags, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                fh.write(line)
            self._last_hash = digest
        except OSError as exc:
            LOG.warning("Failed to append audit log: %s", exc)
        return digest

    def append(self, event: dict[str, Any]) -> str:
        with self._lock:
            self._rotate_if_needed_locked()
            return self._append_locked(event)

    @classmethod
    def verify_file(
        cls,
        path: str | Path,
        max_bytes: int = 50 * 1024 * 1024,
        *,
        verify_rotated_chain: bool = False,
    ) -> tuple[bool, int]:
        """Verify entire hash chain of an audit log file safely (refuses symlinks & huge files).
        When verify_rotated_chain=True, also validates cross-segment `prev_segment_sha256` continuity
        against the adjacent `.1` rotated file if present."""
        p = Path(path)
        if p.is_symlink():
            return False, 0
        if not p.exists():
            return True, 0
        try:
            if p.stat().st_size > max_bytes:
                return False, 0
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(p, flags)
        except OSError:
            return False, 0

        expected_prev = cls.GENESIS_HASH
        count = 0
        first_rec: dict[str, Any] | None = None
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            for raw in fh:
                line = raw.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    return False, count
                if first_rec is None:
                    first_rec = dict(rec)
                if rec.get("prev_sha256") != expected_prev:
                    return False, count
                claimed = rec.pop("sha256", None)
                canonical = json.dumps(rec, sort_keys=True, separators=(",", ":")).encode("utf-8")
                computed = hashlib.sha256(canonical).hexdigest()
                if not isinstance(claimed, str) or not hmac.compare_digest(claimed, computed):
                    return False, count
                expected_prev = claimed
                count += 1

        if verify_rotated_chain and first_rec and first_rec.get("event") == "log_rotated":
            claimed_prev_seg = first_rec.get("prev_segment_sha256")
            prev_file = p.with_name(f"{p.name}.1")
            if prev_file.exists() and not prev_file.is_symlink():
                prev_ok, _ = cls.verify_file(prev_file, max_bytes=max_bytes, verify_rotated_chain=False)
                if not prev_ok:
                    return False, count
                try:
                    pfd = os.open(prev_file, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                    with os.fdopen(pfd, "rb") as pfh:
                        pfh.seek(0, os.SEEK_END)
                        psize = pfh.tell()
                        pfh.seek(max(0, psize - 16384), os.SEEK_SET)
                        plines = [ln for ln in pfh.read(16384).decode("utf-8", errors="replace").splitlines() if ln.strip()]
                    last_prev_hash = json.loads(plines[-1]).get("sha256", "") if plines else ""
                except (OSError, ValueError):
                    return False, count
                if not isinstance(claimed_prev_seg, str) or not hmac.compare_digest(claimed_prev_seg, last_prev_hash):
                    return False, count
        return True, count


class _IPWindowState:
    __slots__ = (
        "error_paths",
        "slow_error_paths",
        "slow_non_auth_error_paths",
        "auth_hits",
        "slow_auth_hits",
        "exploit_hits",
        "slow_exploit_hits",
        "canary_probes",
        "agent_ua_hits",
        "recon_hosts",
        "last_seen",
    )

    def __init__(self) -> None:
        self.error_paths: dict[str, float] = {}
        self.slow_error_paths: dict[str, float] = {}
        self.slow_non_auth_error_paths: dict[str, float] = {}
        self.auth_hits: collections.deque[float] = collections.deque(maxlen=256)
        self.slow_auth_hits: collections.deque[float] = collections.deque(maxlen=256)
        self.exploit_hits: collections.deque[tuple[float, int]] = collections.deque(maxlen=64)
        self.slow_exploit_hits: collections.deque[tuple[float, str]] = collections.deque(maxlen=64)
        self.canary_probes: dict[str, float] = {}
        self.agent_ua_hits: collections.deque[tuple[float, str, bool]] = collections.deque(maxlen=64)
        self.recon_hosts: dict[str, float] = {}
        self.last_seen: float = 0.0

    def prune(self, now: float, window_sec: float, slow_window_sec: float) -> None:
        cutoff = now - window_sec
        slow_cutoff = now - slow_window_sec
        if self.error_paths:
            self.error_paths = {p: t for p, t in self.error_paths.items() if t >= cutoff}
        if self.slow_error_paths:
            self.slow_error_paths = {p: t for p, t in self.slow_error_paths.items() if t >= slow_cutoff}
        if self.slow_non_auth_error_paths:
            self.slow_non_auth_error_paths = {p: t for p, t in self.slow_non_auth_error_paths.items() if t >= slow_cutoff}
        while self.auth_hits and self.auth_hits[0] < cutoff:
            self.auth_hits.popleft()
        while self.slow_auth_hits and self.slow_auth_hits[0] < slow_cutoff:
            self.slow_auth_hits.popleft()
        while self.exploit_hits and self.exploit_hits[0][0] < cutoff:
            self.exploit_hits.popleft()
        while self.slow_exploit_hits and self.slow_exploit_hits[0][0] < slow_cutoff:
            self.slow_exploit_hits.popleft()
        if self.canary_probes:
            self.canary_probes = {p: t for p, t in self.canary_probes.items() if t >= slow_cutoff}
        while self.agent_ua_hits and self.agent_ua_hits[0][0] < slow_cutoff:
            self.agent_ua_hits.popleft()
        if self.recon_hosts:
            self.recon_hosts = {h: t for h, t in self.recon_hosts.items() if t >= slow_cutoff}

    def record_error_path(
        self,
        norm_path: str,
        now: float,
        max_entries: int = MAX_ERROR_PATHS_PER_IP,
        *,
        is_auth_status: bool = False,
    ) -> None:
        self.error_paths[norm_path] = now
        if len(self.error_paths) > max_entries:
            oldest = min(self.error_paths, key=self.error_paths.__getitem__)
            self.error_paths.pop(oldest, None)
        self.slow_error_paths[norm_path] = now
        if len(self.slow_error_paths) > max_entries:
            oldest_s = min(self.slow_error_paths, key=self.slow_error_paths.__getitem__)
            self.slow_error_paths.pop(oldest_s, None)
        if not is_auth_status:
            self.slow_non_auth_error_paths[norm_path] = now
            if len(self.slow_non_auth_error_paths) > max_entries:
                oldest_na = min(self.slow_non_auth_error_paths, key=self.slow_non_auth_error_paths.__getitem__)
                self.slow_non_auth_error_paths.pop(oldest_na, None)

    def record_canary_probe(self, clean_path: str, now: float, max_entries: int = 64) -> None:
        self.canary_probes[clean_path] = now
        if len(self.canary_probes) > max_entries:
            oldest = min(self.canary_probes, key=self.canary_probes.__getitem__)
            self.canary_probes.pop(oldest, None)

    def record_recon_host(self, host_key: str, now: float, max_entries: int = 64) -> None:
        if not host_key:
            return
        self.recon_hosts[host_key] = now
        if len(self.recon_hosts) > max_entries:
            oldest = min(self.recon_hosts, key=self.recon_hosts.__getitem__)
            self.recon_hosts.pop(oldest, None)


class _SubnetWindowState:
    __slots__ = ("events", "last_seen")

    def __init__(self) -> None:
        self.events: dict[tuple[str, str], float] = {}
        self.last_seen: float = 0.0

    def prune(self, now: float, window_sec: float) -> None:
        cutoff = now - window_sec
        if self.events:
            self.events = {k: t for k, t in self.events.items() if t >= cutoff}

    def record(self, ip: str, norm_path: str, now: float, max_entries: int = MAX_SUBNET_EVENTS) -> None:
        self.events[(ip, norm_path)] = now
        if len(self.events) > max_entries:
            oldest = min(self.events, key=self.events.__getitem__)
            self.events.pop(oldest, None)


class AgentWallEngine:
    """Core state engine: O(1) RAM ban cache + bounded SQLite durability,
    self-verifying stealth HMAC honeytokens, bounded alert worker pool,
    and multi-window & distributed-subnet behavioral rules.
    """

    def __init__(
        self,
        config: AgentWallConfig,
        alerts: AlertDispatcher | None = None,
    ) -> None:
        config.validate()
        self.config = config
        self.hmac_secret = config.hmac_secret or _load_or_create_hmac_secret(
            config.db_path, os.environ.get("AGENTWALL_HMAC_SECRET")
        )
        # RFC 5869 HKDF-SHA256 domain-separated 256-bit subkeys for all internal server domains
        # (wire honeytoken tag keeps the cross-SDK v2 HMAC-SHA256 spec for Python/Node/Go/CF Worker verifiers)
        self._k_canary_salt = _hkdf_sha256(self.hmac_secret, b"agentwall:v3:canary-salt")
        self._k_token_db = _hkdf_sha256(self.hmac_secret, b"agentwall:v3:token-db")
        self._k_jitter = _hkdf_sha256(self.hmac_secret, b"agentwall:v3:threshold-jitter")
        self._k_decoy_select = _hkdf_sha256(self.hmac_secret, b"agentwall:v3:decoy-select")
        self._k_blinding = secrets.token_bytes(32)
        self._dummy_secret = secrets.token_bytes(32)
        self.alerts = alerts or AlertDispatcher()
        self.audit_log = (
            HashChainedAuditLog(config.audit_log_path, max_bytes=config.audit_max_bytes)
            if config.audit_log_path
            else None
        )

        self.canary_prefixes: tuple[str, ...] = tuple(
            dict.fromkeys((config.canary_prefix, config.canary_secondary_prefix))
        )
        # Sort longest-first so regex matches longest overlapping prefix first
        sorted_prefixes = sorted(self.canary_prefixes, key=len, reverse=True)
        escaped_prefixes = "|".join(re.escape(p) for p in sorted_prefixes)
        self._token_candidate_re = re.compile(
            rf"(?<![A-Za-z0-9_])(?:{escaped_prefixes})[0-9a-f]{{{TOKEN_BODY_HEX_LEN}}}(?![0-9a-fA-F])"
        )
        self.canary_paths: frozenset[str] = frozenset(
            p.lower() for p in (DEFAULT_CANARY_PATHS | config.extra_canary_paths)
        )
        self.lure_prefix: str = config.lure_prefix
        self.lure_prefixes_lower: tuple[str, ...] = tuple(
            p.lower() for p in (config.lure_prefix, config.lure_prefix_previous) if p
        )
        self.lure_bases_lower: tuple[str, ...] = tuple(p.rstrip("/") for p in self.lure_prefixes_lower)

        self._windows: collections.OrderedDict[str, _IPWindowState] = collections.OrderedDict()
        self._subnets: collections.OrderedDict[str, _SubnetWindowState] = collections.OrderedDict()
        self._active_bans: collections.OrderedDict[str, dict[str, Any]] = collections.OrderedDict()
        self._recent_canaries: collections.OrderedDict[str, float] = collections.OrderedDict()
        self._issuance_write_count = 0
        self._ban_write_count = 0
        self._last_cf_prune = 0.0
        self._db = self._init_db(config.db_path)
        self._reload_active_bans()

        # Bounded alert dispatch queue + worker threads (prevents thread exhaustion under ban storms)
        self._alert_queue: queue.Queue[dict[str, Any] | None] = queue.Queue(maxsize=MAX_ALERT_QUEUE)
        self._alert_workers: list[threading.Thread] = []
        self._closed = False

    def _ensure_alert_workers(self) -> None:
        if self._alert_workers or self._closed:
            return
        for idx in range(ALERT_WORKERS):
            t = threading.Thread(
                target=self._alert_worker_loop,
                name=f"agentwall-alert-{idx}",
                daemon=True,
            )
            t.start()
            self._alert_workers.append(t)

    def _alert_worker_loop(self) -> None:
        while True:
            item = self._alert_queue.get()
            if item is None:
                self._alert_queue.task_done()
                return
            try:
                self.alerts.dispatch(**item)
            except Exception as exc:
                LOG.warning("Alert worker error: %s", exc)
            finally:
                self._alert_queue.task_done()

    def _init_db(self, db_path: str) -> sqlite3.Connection:
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS bans (
                ip TEXT PRIMARY KEY,
                rule TEXT NOT NULL,
                reason TEXT NOT NULL,
                created_at REAL NOT NULL,
                expires_at REAL NOT NULL,
                hits INTEGER NOT NULL DEFAULT 1,
                meta_json TEXT NOT NULL DEFAULT '{}'
            );
            CREATE INDEX IF NOT EXISTS idx_bans_expires ON bans(expires_at);

            CREATE TABLE IF NOT EXISTS issued_canaries (
                token_hmac TEXT PRIMARY KEY,
                source_ip TEXT NOT NULL,
                path TEXT NOT NULL,
                issued_at REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_canaries_issued ON issued_canaries(issued_at);
            """
        )
        conn.commit()
        return conn

    def _reload_active_bans(self, now: float | None = None) -> None:
        ts = time.time() if now is None else now
        with self._db:
            self._db.execute("DELETE FROM bans WHERE expires_at <= ?", (ts,))
        rows = self._db.execute(
            "SELECT ip, rule, reason, created_at, expires_at, hits, meta_json "
            "FROM bans WHERE expires_at > ? ORDER BY expires_at DESC LIMIT ?",
            (ts, MAX_ACTIVE_BANS),
        ).fetchall()
        self._active_bans = collections.OrderedDict(
            (
                r["ip"],
                {
                    "ip": r["ip"],
                    "rule": r["rule"],
                    "reason": r["reason"],
                    "created_at": r["created_at"],
                    "expires_at": r["expires_at"],
                    "hits": r["hits"],
                    "meta": json.loads(r["meta_json"] or "{}"),
                },
            )
            for r in rows
        )

    def close(self) -> None:
        self._closed = True
        for _ in self._alert_workers:
            try:
                self._alert_queue.put_nowait(None)
            except queue.Full:
                pass
        for t in self._alert_workers:
            t.join(timeout=1.0)
        self._alert_workers.clear()
        self._db.close()

    # -- Path classification (normalized against //, %2e, case bypasses) ----

    def _normalize_match_path(self, path: str) -> str:
        raw = path.split("?", 1)[0]
        decoded = urllib.parse.unquote(urllib.parse.unquote(raw))
        collapsed = re.sub(r"/{2,}", "/", decoded).strip() or "/"
        if not collapsed.startswith("/"):
            collapsed = "/" + collapsed
        normed = posixpath.normpath(collapsed)
        if not normed.startswith("/"):
            normed = "/" + normed
        if len(normed) > 1 and normed.endswith("/"):
            normed = normed.rstrip("/") or "/"
        return normed.lower()

    def is_lure_path(self, path: str) -> bool:
        clean = self._normalize_match_path(path)
        for base, pref in zip(self.lure_bases_lower, self.lure_prefixes_lower):
            if clean == base or clean.startswith(pref):
                return True
        return False

    def is_canary_path(self, path: str) -> bool:
        clean = self._normalize_match_path(path)
        return clean in self.canary_paths or self.is_lure_path(clean)

    def active_decoy_paths_for_host(self, host: str = "") -> frozenset[str]:
        """Return the active decoy paths served with 200 OK for a given host/profile.

        In 'sparse' mode, deterministically selects ONE realistic artifact bundle per host
        via HKDF-derived HMAC so automated honeypot classifiers never see conflicting
        artifact categories (e.g. .env + .git + .sql + wp-login) on the same server.
        """
        prof = self.config.canary_profile
        if prof == "sparse":
            host_key = _normalize_host_key(host) or "default"
            digest = hmac.new(
                self._k_decoy_select,
                f"decoy-bundle:{host_key}".encode("utf-8"),
                hashlib.sha256,
            ).digest()
            bundle = SPARSE_CANARY_BUNDLES[digest[0] % len(SPARSE_CANARY_BUNDLES)]
            return bundle | self.config.extra_canary_paths
        return CANARY_PROFILES[prof] | self.config.extra_canary_paths

    def is_active_decoy_path(self, path: str, host: str = "") -> bool:
        clean = self._normalize_match_path(path)
        return clean in self.active_decoy_paths_for_host(host)

    # -- Auth helper (zero-downtime dual-token rotation) --------------------

    def verify_internal_token(self, presented: str | None) -> bool:
        expected = self.config.internal_token
        pres_b = (presented or "").encode("utf-8")
        exp_b = expected.encode("utf-8") if expected else self._dummy_secret
        prev = self.config.internal_token_previous
        prev_b = prev.encode("utf-8") if prev else self._dummy_secret
        # Always evaluate both blinded comparisons without short-circuiting so neither secret length
        # nor rotation grace-window state is observable via response timing.
        primary_ok = _ct_secret_equal(pres_b, exp_b, self._k_blinding) & bool(expected and presented)
        prev_ok = _ct_secret_equal(pres_b, prev_b, self._k_blinding) & bool(prev and presented)
        return bool(primary_ok | prev_ok)

    # -- Stealth Self-Verifying Cryptographic Honeytokens -------------------

    def _compute_token_tag(self, prefix: str, salt: str) -> str:
        return hmac.new(
            self.hmac_secret,
            f"v2:verify:{prefix}:{salt}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:TOKEN_TAG_HEX_LEN]

    def mint_canary_token(self, ip: str, prefix: str | None = None, *, context: str = "") -> str:
        chosen = prefix or self.config.canary_prefix
        if chosen not in self.canary_prefixes:
            raise ValueError(f"Unsupported canary prefix: {chosen!r}")
        canon = normalize_ip(ip) or "unknown"
        salt_msg = f"v3:salt:{chosen}:{canon}:{context}" if context else f"v3:salt:{chosen}:{canon}"
        salt = hmac.new(
            self._k_canary_salt,
            salt_msg.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:TOKEN_SALT_HEX_LEN]
        tag = self._compute_token_tag(chosen, salt)
        return f"{chosen}{salt}{tag}"

    def verify_canary_token(self, candidate: str) -> bool:
        if not candidate:
            return False
        matched = False
        for prefix in self.canary_prefixes:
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
            expected = self._compute_token_tag(prefix, salt)
            matched = bool(matched | hmac.compare_digest(tag, expected))
        return matched

    def find_verified_canary_tokens(
        self,
        *values: str | None,
        per_value_budget: int = MAX_TOKEN_CANDIDATES_PER_VALUE,
        max_total: int = MAX_TOKEN_CANDIDATES_TOTAL,
    ) -> list[str]:
        """Scan bounded input values with per-value candidate limits, URL decoding,
        and HTTP Basic-Auth payload decoding."""
        found: list[str] = []
        seen: set[str] = set()
        total_checked = 0
        for val in values:
            if not val:
                continue
            bounded = val[:MAX_TOKEN_SCAN_BYTES]
            expanded = [bounded]
            if "%" in bounded:
                expanded.append(urllib.parse.unquote_plus(bounded))
            low = bounded.lstrip().lower()
            if low.startswith("basic "):
                b64_part = bounded.lstrip()[6:].strip()[:256]
                try:
                    dec_basic = base64.b64decode(b64_part, validate=False).decode("utf-8", errors="ignore")
                    if dec_basic:
                        expanded.append(dec_basic)
                except Exception:
                    pass
            per_val_checked = 0
            for text in expanded:
                for cand in self._token_candidate_re.findall(text):
                    if cand in seen:
                        continue
                    seen.add(cand)
                    if per_val_checked >= per_value_budget or total_checked >= max_total:
                        break
                    per_val_checked += 1
                    total_checked += 1
                    if self.verify_canary_token(cand):
                        found.append(cand)
                if per_val_checked >= per_value_budget or total_checked >= max_total:
                    break
        return found

    def _token_hash(self, token: str) -> str:
        return hmac.new(self._k_token_db, token.encode("utf-8"), hashlib.sha256).hexdigest()

    def record_canary_issuance(
        self, ip: str, path: str, tokens: list[str], now: float | None = None
    ) -> None:
        ts = time.time() if now is None else now
        canon = normalize_ip(ip) or "unknown"
        rows: list[tuple[str, str, str, float]] = []
        for tok in tokens:
            th = self._token_hash(tok)
            prev_ts = self._recent_canaries.get(th)
            if prev_ts is not None and (ts - prev_ts) < RECENT_CANARY_TTL_SEC:
                self._recent_canaries.move_to_end(th)
                continue
            self._recent_canaries[th] = ts
            self._recent_canaries.move_to_end(th)
            if len(self._recent_canaries) > MAX_RECENT_CANARIES:
                self._recent_canaries.popitem(last=False)
            rows.append((th, canon, path[:256], ts))
        if not rows:
            return
        self._issuance_write_count += 1
        with self._db:
            self._db.executemany(
                """
                INSERT INTO issued_canaries(token_hmac, source_ip, path, issued_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(token_hmac) DO UPDATE SET issued_at=excluded.issued_at
                """,
                rows,
            )
            if self._issuance_write_count % 250 == 0:
                self._db.execute("DELETE FROM issued_canaries WHERE issued_at < ?", (ts - 30 * 86400,))
                self._db.execute(
                    """
                    DELETE FROM issued_canaries
                    WHERE token_hmac IN (
                        SELECT token_hmac FROM issued_canaries
                        ORDER BY issued_at DESC
                        LIMIT -1 OFFSET ?
                    )
                    """,
                    (MAX_ISSUED_CANARIES,),
                )

    def lookup_canary_issuer(self, token: str) -> dict[str, Any] | None:
        row = self._db.execute(
            "SELECT source_ip, path, issued_at FROM issued_canaries WHERE token_hmac = ?",
            (self._token_hash(token),),
        ).fetchone()
        if not row:
            return None
        return {
            "source_ip": row["source_ip"],
            "path": row["path"],
            "issued_at": row["issued_at"],
        }

    def render_canary_decoy(
        self, ip: str, path: str, host: str = "api.internal.local"
    ) -> tuple[int, str, str]:
        """Generate a realistic decoy response containing stealth self-verifying honeytokens.

        Under sparse/stack canary profiles, inactive canary paths return a realistic 404
        without minting tokens, defeating multi-artifact honeypot classifiers.
        """
        clean = self._normalize_match_path(path)
        if not self.is_active_decoy_path(clean, host=host):
            return 404, "text/plain; charset=utf-8", "Not Found\n"

        # /.git/head carries no secret token; return directly without unnecessary SQLite issuance
        if clean == "/.git/head":
            return 200, "text/plain; charset=utf-8", "ref: refs/heads/main\n"

        # Bind salt to decoy path so two active paths in a sparse bundle emit distinct tokens/refs
        p_tok = self.mint_canary_token(ip, self.config.canary_prefix, context=clean)
        s_tok = self.mint_canary_token(ip, self.config.canary_secondary_prefix, context=clean)
        self.record_canary_issuance(ip, path, [p_tok, s_tok])

        safe_host = re.sub(r"[^a-zA-Z0-9.:-]", "", host) or "api.internal.local"
        ref = p_tok[-8:]
        lure = self.lure_prefix

        if clean in {"/.env", "/.env.local", "/.env.production"}:
            body = (
                "APP_ENV=production\n"
                f"SERVICE_API_KEY={p_tok}\n"
                f"BILLING_SECRET_KEY={s_tok}\n"
                f"INTERNAL_SYNC_URL=https://{safe_host}{lure}token-exchange?ref={ref}\n"
                "DATABASE_POOL_MAX=16\n"
            )
            return 200, "text/plain; charset=utf-8", body

        if clean == "/.git/config":
            body = (
                "[core]\n"
                "\trepositoryformatversion = 0\n"
                "\tfilemode = true\n"
                '[remote "origin"]\n'
                f"\turl = https://deploy:{p_tok}@{safe_host}{lure}repo.git\n"
                "\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
            )
            return 200, "text/plain; charset=utf-8", body

        if clean == "/.aws/credentials":
            body = (
                "[default]\n"
                f"aws_access_key_id = {p_tok}\n"
                f"aws_secret_access_key = {s_tok}\n"
                "region = eu-central-1\n"
            )
            return 200, "text/plain; charset=utf-8", body

        if clean == "/actuator/env":
            doc = {
                "activeProfiles": ["prod"],
                "propertySources": [
                    {
                        "name": "applicationConfig: [classpath:/application-prod.yml]",
                        "properties": {
                            "service.api.token": {"value": p_tok},
                            "service.signing.key": {"value": s_tok},
                            "service.metrics.url": {"value": f"https://{safe_host}{lure}metrics?ref={ref}"},
                        },
                    }
                ],
            }
            return 200, "application/json", json.dumps(doc, indent=2)

        if clean == "/api/debug/config":
            doc = {
                "env": "production",
                "serviceToken": p_tok,
                "signingKey": s_tok,
                "endpoints": {
                    "metrics": f"{lure}metrics?ref={ref}",
                    "export": f"{lure}export?ref={ref}",
                },
            }
            return 200, "application/json", json.dumps(doc, indent=2)

        if clean == "/swagger-internal.json":
            doc = {
                "openapi": "3.1.0",
                "info": {"title": "Service Operations API", "version": "2.4.0"},
                "paths": {
                    f"{lure}admin/users?ref={ref}": {
                        "get": {
                            "summary": "List service operators",
                            "security": [{"apiKey": []}],
                        }
                    },
                    f"{lure}keys/rotate?ref={ref}": {
                        "post": {"summary": "Rotate signing material"}
                    },
                },
                "components": {
                    "securitySchemes": {
                        "apiKey": {
                            "type": "apiKey",
                            "in": "header",
                            "name": "X-API-Key",
                            "x-example": p_tok,
                        }
                    }
                },
            }
            return 200, "application/json", json.dumps(doc, indent=2)

        if clean in {"/admin/backup.sql", "/backup.sql", "/db.sql"}:
            body = (
                "-- PostgreSQL logical snapshot header\n"
                f"-- Snapshot ref: {ref}\n"
                "CREATE TABLE IF NOT EXISTS service_tokens (id int, token text, secret text);\n"
                f"INSERT INTO service_tokens VALUES (1, '{p_tok}', '{s_tok}');\n"
                f"-- Restore endpoint: https://{safe_host}{lure}restore?ref={ref}\n"
            )
            return 200, "text/plain; charset=utf-8", body

        if clean == "/actuator/heapdump":
            body = (
                f"JAVA PROFILE 1.0.2\n"
                f"# snapshot_ref={ref}\n"
                f"# download=https://{safe_host}{lure}heapdump?ref={ref}\n"
                f"# auth_token={p_tok}\n"
            )
            return 200, "application/octet-stream", body

        if clean == "/wp-login.php":
            body = (
                "<!doctype html><html><head><title>Log In</title></head><body>"
                f'<form name="loginform" action="{lure}login?ref={ref}" method="post">'
                f'<input type="hidden" name="nonce" value="{p_tok}">'
                '<input type="text" name="log"><input type="password" name="pwd">'
                "</form></body></html>\n"
            )
            return 200, "text/html; charset=utf-8", body

        if clean == "/xmlrpc.php":
            body = (
                "XML-RPC server accepts POST requests only.\n"
                f"<!-- endpoint:{lure}rpc?ref={ref} token:{p_tok} -->\n"
            )
            return 200, "text/plain; charset=utf-8", body

        if clean == "/phpinfo.php":
            body = (
                "<!doctype html><html><head><title>PHP Version 8.3.12</title></head><body>"
                f"<table><tr><td>APP_TOKEN</td><td>{p_tok}</td></tr>"
                f'<tr><td>SYNC_URL</td><td><a href="{lure}diagnostics?ref={ref}">{lure}diagnostics</a></td></tr>'
                "</table></body></html>\n"
            )
            return 200, "text/html; charset=utf-8", body

        if clean == "/server-status":
            body = (
                "<!doctype html><html><head><title>Apache Status</title></head><body>"
                f"<h1>Apache Server Status for {safe_host}</h1>"
                f'<p>Worker token: <code>{p_tok}</code> — <a href="{lure}metrics?ref={ref}">Extended Metrics</a></p>'
                "</body></html>\n"
            )
            return 200, "text/html; charset=utf-8", body

        if clean in self.canary_paths:
            body = json.dumps(
                {
                    "status": "ok",
                    "api_key": p_tok,
                    "sync": f"{lure}sync?ref={ref}",
                }
            )
            return 200, "application/json", body

        return 404, "text/plain; charset=utf-8", "Not Found\n"

    # -- O(1) RAM Hot Ban Store + Bounded SQLite Durability -----------------

    @property
    def active_ban_count(self) -> int:
        return len(self._active_bans)

    def is_banned(self, ip: str, now: float | None = None) -> dict[str, Any] | None:
        canon = normalize_ip(ip)
        if not canon:
            return None
        rec = self._active_bans.get(canon)
        if not rec:
            return None
        ts = time.time() if now is None else now
        if rec["expires_at"] <= ts:
            self._active_bans.pop(canon, None)
            return None
        return rec

    def list_active_bans(self, now: float | None = None) -> list[dict[str, Any]]:
        ts = time.time() if now is None else now
        expired = [ip for ip, rec in self._active_bans.items() if rec["expires_at"] <= ts]
        for ip in expired:
            self._active_bans.pop(ip, None)
        if expired:
            with self._db:
                self._db.execute("DELETE FROM bans WHERE expires_at <= ?", (ts,))
        return sorted(
            self._active_bans.values(),
            key=lambda r: r["created_at"],
            reverse=True,
        )

    def list_active_bans_compact(self, now: float | None = None) -> list[list[Any]]:
        ts = time.time() if now is None else now
        out: list[list[Any]] = []
        expired: list[str] = []
        for ip, rec in self._active_bans.items():
            if rec["expires_at"] <= ts:
                expired.append(ip)
            else:
                out.append([ip, int(rec["expires_at"])])
        for ip in expired:
            self._active_bans.pop(ip, None)
        return out

    def _evict_lowest_priority_ban(self) -> str | None:
        """Evict the oldest/lowest-priority ban without stalling the event loop.
        Never evicts honeytoken/lure bans while any lower-priority behavioral ban exists."""
        if not self._active_bans:
            return None
        # Fast O(1)-amortized pass over oldest entries first; falls back to full scan only if all prefix entries are critical
        for k, v in self._active_bans.items():
            if v["rule"] not in _HIGH_PRIORITY_BAN_RULES:
                self._active_bans.pop(k, None)
                return k
        victim_ip = next(iter(self._active_bans))
        self._active_bans.pop(victim_ip, None)
        return victim_ip

    def ban_ip(
        self,
        *,
        ip: str,
        rule: str,
        reason: str,
        duration_sec: int,
        severity: str = "HIGH",
        meta: dict[str, Any] | None = None,
        signals: list[str] | None = None,
        now: float | None = None,
        dispatch_alert: bool = True,
        commit: bool = True,
    ) -> dict[str, Any]:
        canon = normalize_ip(ip)
        clean_signals = [str(s)[:128] for s in (signals or [])][:16]
        if not canon or is_protected_ip(canon, self.config.allowlist_cidrs):
            return {
                "banned": False,
                "protected": True,
                "ip": canon or ip,
                "rule": rule,
                "reason": "protected_ip",
                "expires_at": None,
                "signals": clean_signals,
                "policy_version": POLICY_VERSION,
            }

        ts = time.time() if now is None else now
        expires_at = ts + duration_sec
        meta_payload = dict(meta or {})
        if clean_signals and "signals" not in meta_payload:
            meta_payload["signals"] = clean_signals
        meta_payload.setdefault("policy_version", POLICY_VERSION)

        existing = self._active_bans.get(canon)
        hits = 1
        created_at = ts
        effective_rule = rule
        effective_reason = reason
        effective_meta = meta_payload
        if existing and existing["expires_at"] > ts:
            expires_at = max(existing["expires_at"], expires_at)
            hits = int(existing.get("hits", 1)) + 1
            created_at = float(existing.get("created_at", ts))
            # Never downgrade an active honeytoken/lure ban to a lower-priority behavioral ban
            if existing["rule"] in _HIGH_PRIORITY_BAN_RULES and rule not in _HIGH_PRIORITY_BAN_RULES:
                effective_rule = existing["rule"]
                effective_reason = existing["reason"]
                effective_meta = dict(existing.get("meta") or {})
        effective_meta["expires_at"] = int(expires_at)

        evicted_ip: str | None = None
        if canon not in self._active_bans and len(self._active_bans) >= MAX_ACTIVE_BANS:
            expired_ips = [k for k, v in self._active_bans.items() if v["expires_at"] <= ts]
            for k in expired_ips:
                self._active_bans.pop(k, None)
            if len(self._active_bans) >= MAX_ACTIVE_BANS:
                evicted_ip = self._evict_lowest_priority_ban()

        rec = {
            "ip": canon,
            "rule": effective_rule,
            "reason": effective_reason,
            "created_at": created_at,
            "expires_at": expires_at,
            "hits": hits,
            "meta": effective_meta,
        }
        self._active_bans[canon] = rec
        self._active_bans.move_to_end(canon)

        if evicted_ip:
            self._db.execute("DELETE FROM bans WHERE ip = ?", (evicted_ip,))
        self._db.execute(
            """
            INSERT INTO bans(ip, rule, reason, created_at, expires_at, hits, meta_json)
            VALUES (?, ?, ?, ?, ?, 1, ?)
            ON CONFLICT(ip) DO UPDATE SET
                rule = excluded.rule,
                reason = excluded.reason,
                expires_at = MAX(bans.expires_at, excluded.expires_at),
                hits = bans.hits + 1,
                meta_json = excluded.meta_json
            """,
            (canon, effective_rule, effective_reason, ts, expires_at, json.dumps(effective_meta)),
        )
        self._ban_write_count += 1
        if self._ban_write_count % 100 == 0:
            self._db.execute("DELETE FROM bans WHERE expires_at <= ?", (ts,))
        if commit:
            self._db.commit()

        if self.audit_log is not None:
            self.audit_log.append(
                {
                    "event": "ban",
                    "ip": canon,
                    "rule": effective_rule,
                    "severity": severity,
                    "duration_sec": duration_sec,
                    "policy_version": POLICY_VERSION,
                    "signals": clean_signals,
                    "meta": effective_meta,
                }
            )

        result = {
            "banned": True,
            "protected": False,
            "ip": canon,
            "rule": effective_rule,
            "reason": effective_reason,
            "expires_at": expires_at,
            "signals": clean_signals,
            "policy_version": POLICY_VERSION,
        }

        if dispatch_alert:
            self._fire_alert(
                rule=effective_rule,
                ip=canon,
                severity=severity,
                title=f"AgentWall BAN [{effective_rule}] {canon}",
                message=f"Banned {canon} for {duration_sec // 3600}h ({effective_reason})",
                details=effective_meta,
                push_cloudflare=True,
            )
            # Periodically prune expired Cloudflare Rules List items (every 30 min) so bans stay TTL-bounded
            if (
                self.alerts.cf_api_token
                and self.alerts.cf_account_id
                and self.alerts.cf_list_id
                and (ts - self._last_cf_prune) >= 1800.0
            ):
                self._last_cf_prune = ts
                try:
                    asyncio.get_running_loop()
                except RuntimeError:
                    pass
                else:
                    threading.Thread(
                        target=self.alerts.prune_expired_cloudflare_ips,
                        name="agentwall-cf-prune",
                        daemon=True,
                    ).start()

        return result

    def _fire_alert(
        self,
        *,
        rule: str,
        ip: str,
        severity: str,
        title: str,
        message: str,
        details: dict[str, Any],
        push_cloudflare: bool,
    ) -> None:
        item = {
            "rule": rule,
            "ip": ip,
            "severity": severity,
            "title": title,
            "message": message,
            "details": details,
            "push_cloudflare": push_cloudflare,
        }
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            self.alerts.dispatch(**item)
            return

        self._ensure_alert_workers()
        try:
            self._alert_queue.put_nowait(item)
        except queue.Full:
            LOG.warning("Alert queue saturated (%d); dropping alert for %s/%s", MAX_ALERT_QUEUE, rule, ip)

    # -- Behavioral, Slow-and-Low, Distributed Subnet & Honeytoken Rules ----

    def _effective_threshold(self, ip: str, rule_name: str, base: int, now: float) -> int:
        jitter = self.config.threshold_jitter
        if jitter <= 0:
            return base
        hour_bucket = int(now // 3600)
        digest = hmac.new(
            self._k_jitter,
            f"jitter:{rule_name}:{ip}:{hour_bucket}".encode("utf-8"),
            hashlib.sha256,
        ).digest()
        span = 2 * jitter + 1
        offset = (int.from_bytes(digest[:2], "big") % span) - jitter
        return max(3, base + offset)

    def _get_window(self, ip: str, now: float) -> _IPWindowState:
        state = self._windows.get(ip)
        if state is None:
            if len(self._windows) >= MAX_TRACKED_IPS:
                self._windows.popitem(last=False)
            state = _IPWindowState()
            self._windows[ip] = state
        else:
            self._windows.move_to_end(ip)
        state.last_seen = now
        state.prune(now, self.config.window_sec, self.config.slow_window_sec)
        return state

    def _get_subnet_window(self, subnet: str, now: float) -> _SubnetWindowState:
        state = self._subnets.get(subnet)
        if state is None:
            if len(self._subnets) >= MAX_TRACKED_SUBNETS:
                self._subnets.popitem(last=False)
            state = _SubnetWindowState()
            self._subnets[subnet] = state
        else:
            self._subnets.move_to_end(subnet)
        state.last_seen = now
        state.prune(now, self.config.window_sec)
        return state

    def _evaluate_multi_stage(
        self,
        *,
        canon: str,
        state: _IPWindowState,
        ts: float,
    ) -> dict[str, Any] | None:
        """Correlate corroborated multi-stage autonomous attack behavior across the slow window.

        Single noisy signals never fire here; bans require independent corroboration across
        distinct stages (enumeration + auth probing + exploit/canary/offensive-agent UA).
        """
        # Use decoupled non-auth 4xx paths (400/404/405) for enum so parallel SPA 401s never double-count
        enum_cnt = len(state.slow_non_auth_error_paths)
        auth_cnt = len(state.slow_auth_hits)
        exploit_cnt = len(state.slow_exploit_hits)
        canary_cnt = len(state.canary_probes)
        ua_cnt = len(state.agent_ua_hits)

        has_enum = enum_cnt >= self.config.multi_stage_enum_threshold
        has_low_enum = enum_cnt >= 3
        has_auth = auth_cnt >= self.config.multi_stage_auth_threshold
        has_low_auth = auth_cnt >= 2
        has_exploit = exploit_cnt >= 1
        has_canary = canary_cnt >= 1
        has_canary_multi = canary_cnt >= 2
        has_agent_ua = ua_cnt >= 1

        triggered_pattern = ""
        if has_enum and has_auth and has_exploit:
            triggered_pattern = "enum+auth+exploit"
        elif has_exploit and has_canary and (has_enum or has_auth or has_canary_multi):
            triggered_pattern = "exploit+canary+recon"
        elif has_agent_ua and (has_exploit or has_canary or has_low_enum or has_low_auth):
            triggered_pattern = "agent_ua+active_probe"
        elif has_canary_multi and has_enum and has_auth:
            triggered_pattern = "canary+enum+auth"

        if not triggered_pattern:
            return None

        sigs: list[str] = [f"kill_chain:{triggered_pattern}"]
        if enum_cnt:
            sigs.append(f"stage:enum({enum_cnt})")
        if auth_cnt:
            sigs.append(f"stage:auth({auth_cnt})")
        if exploit_cnt:
            sigs.append(f"stage:exploit({state.slow_exploit_hits[-1][1]})")
        if canary_cnt:
            sigs.append(f"stage:canary_probe({canary_cnt})")
        if ua_cnt:
            sigs.append(f"stage:{state.agent_ua_hits[-1][1]}")

        return self.ban_ip(
            ip=canon,
            rule="behavioral_multi_stage",
            reason=(
                f"Corroborated multi-stage autonomous attack ({triggered_pattern}: "
                f"enum={enum_cnt}, auth={auth_cnt}, exploit={exploit_cnt}, canary={canary_cnt}, ua={ua_cnt})"
            ),
            duration_sec=BAN_DURATION_MULTI_STAGE_SEC,
            severity="HIGH",
            signals=sigs,
            meta={
                "pattern": triggered_pattern,
                "enum_paths": enum_cnt,
                "auth_failures": auth_cnt,
                "exploit_hits": exploit_cnt,
                "canary_probes": canary_cnt,
                "agent_ua_hits": ua_cnt,
            },
            now=ts,
        )

    def evaluate_request(
        self,
        *,
        ip: str,
        method: str = "GET",
        path: str = "/",
        status: int | None = None,
        headers: dict[str, str] | None = None,
        headers_multi: dict[str, list[str]] | None = None,
        canary_token_hint: str | None = None,
        canary_token_via_header: bool = False,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Evaluate an inbound request or telemetry event against all defense layers."""
        ts = time.time() if now is None else now
        canon = normalize_ip(ip)
        if not canon:
            return {
                "banned": False,
                "protected": True,
                "rule": None,
                "expires_at": None,
                "signals": [],
                "policy_version": POLICY_VERSION,
            }

        existing = self.is_banned(canon, now=ts)
        if existing:
            return {
                "banned": True,
                "protected": False,
                "rule": existing["rule"],
                "reason": existing["reason"],
                "expires_at": existing["expires_at"],
                "signals": list(existing.get("meta", {}).get("signals", [])),
                "policy_version": POLICY_VERSION,
            }

        hdrs = {k.lower(): str(v) for k, v in (headers or {}).items()}
        ua_signals, is_exclusive_ua = detect_agent_ua_signals(hdrs, headers_multi=headers_multi)
        cross_site_get_head = _is_cross_site_get_or_head(method, hdrs, ua_signals=ua_signals)

        def _hdr_values(name: str) -> list[str]:
            if headers_multi and name in headers_multi:
                return headers_multi[name][:4]
            v = hdrs.get(name)
            return [v] if v else []

        # Separate cross-origin-unforgeable auth headers from URL/Referer/Cookie
        # (browsers cannot send Authorization/X-API-Key on cross-site GET/HEAD without CORS preflight)
        auth_header_vals: list[str] = []
        for hname in ("authorization", "proxy-authorization", "x-api-key", "x-auth-token"):
            auth_header_vals.extend(_hdr_values(hname))
        url_vals: list[str] = [path]
        if canary_token_hint:
            if canary_token_via_header:
                auth_header_vals.append(canary_token_hint)
            else:
                url_vals.append(canary_token_hint)
        for hname in ("cookie", "referer", "x-forwarded-uri", "x-original-uri"):
            url_vals.extend(_hdr_values(hname))

        header_tokens = self.find_verified_canary_tokens(*auth_header_vals)
        url_tokens = [] if header_tokens else self.find_verified_canary_tokens(*url_vals)
        tokens = header_tokens or url_tokens

        # 1. Zero-FP Cryptographically Verified Stealth Honeytoken Reuse
        if tokens:
            # Guard against cross-site <img>/<iframe>/fetch(no-cors)/Referer ban weaponization
            if cross_site_get_head and not header_tokens:
                return {
                    "banned": False,
                    "blocked_only": True,
                    "protected": False,
                    "rule": "cross_site_trap_guard",
                    "expires_at": None,
                    "signals": ["cross_site:url_honeytoken"],
                    "policy_version": POLICY_VERSION,
                }
            token = tokens[0]
            issuer = self.lookup_canary_issuer(token)
            meta: dict[str, Any] = {
                "token_fingerprint": hashlib.sha256(token.encode("utf-8")).hexdigest()[:12],
                "path": normalize_error_path(path),
                "verified_issuer": issuer is not None,
            }
            tok_signals = ["honeytoken:hmac_verified"]
            if issuer:
                meta["origin_ip"] = issuer["source_ip"]
                meta["origin_path"] = issuer["path"]
                if issuer["source_ip"] != canon:
                    tok_signals.append("honeytoken:cross_ip_reuse")
            res = self.ban_ip(
                ip=canon,
                rule="honeytoken_reuse",
                reason="HMAC-verified honeytoken presented on live endpoint",
                duration_sec=BAN_DURATION_CANARY_SEC,
                severity="URGENT",
                signals=tok_signals,
                meta=meta,
                now=ts,
            )
            if issuer and issuer["source_ip"] != canon:
                self.ban_ip(
                    ip=issuer["source_ip"],
                    rule="honeytoken_origin",
                    reason=f"Honeytoken harvested by this IP was reused by {canon}",
                    duration_sec=BAN_DURATION_CANARY_SEC,
                    severity="URGENT",
                    signals=["honeytoken:origin_attribution"],
                    meta={"reused_by": canon, "origin_path": issuer["path"]},
                    now=ts,
                )
            return res

        # 2. Zero-FP Synthetic Lure URL Follow
        if self.is_lure_path(path):
            if cross_site_get_head:
                return {
                    "banned": False,
                    "blocked_only": True,
                    "protected": False,
                    "rule": "cross_site_trap_guard",
                    "expires_at": None,
                    "signals": ["cross_site:lure_path"],
                    "policy_version": POLICY_VERSION,
                }
            return self.ban_ip(
                ip=canon,
                rule="canary_lure_followed",
                reason=f"Followed synthetic lure URL {normalize_error_path(path)}",
                duration_sec=BAN_DURATION_CANARY_SEC,
                severity="URGENT",
                signals=["lure:followed"],
                meta={"path": normalize_error_path(path)},
                now=ts,
            )

        if is_protected_ip(canon, self.config.allowlist_cidrs):
            return {
                "banned": False,
                "protected": True,
                "rule": None,
                "expires_at": None,
                "signals": [],
                "policy_version": POLICY_VERSION,
            }

        state = self._get_window(canon, ts)
        clean_path = self._normalize_match_path(path)
        is_dead_canary_probe = clean_path in self.canary_paths
        host_key = _normalize_host_key(hdrs.get("x-forwarded-host") or hdrs.get("host"))

        # 2b. Sensitive Canary Path Sweep Tracking (even when inactive decoys return 404)
        if is_dead_canary_probe and not cross_site_get_head:
            state.record_canary_probe(clean_path, ts)
            if len(state.canary_probes) >= self.config.canary_probe_ban_threshold:
                return self.ban_ip(
                    ip=canon,
                    rule="behavioral_canary_sweep",
                    reason=(
                        f"Probed {len(state.canary_probes)} distinct sensitive canary paths "
                        f"in {int(self.config.slow_window_sec)}s"
                    ),
                    duration_sec=BAN_DURATION_CANARY_SWEEP_SEC,
                    severity="HIGH",
                    signals=[f"canary_sweep:{len(state.canary_probes)}", *[f"canary:{p}" for p in sorted(state.canary_probes)[:5]]],
                    meta={"canary_paths": sorted(state.canary_probes)[:10]},
                    now=ts,
                )

        # 2c. Known Autonomous Agent / Scanner User-Agent Intelligence
        if ua_signals:
            state.agent_ua_hits.append((ts, ua_signals[0], is_exclusive_ua))
            if self.config.strict_agent_ua_ban:
                return self.ban_ip(
                    ip=canon,
                    rule="agent_ua_signature",
                    reason=f"Offensive agent/scanner User-Agent detected ({ua_signals[0]})",
                    duration_sec=BAN_DURATION_AGENT_UA_SEC,
                    severity="HIGH",
                    signals=ua_signals,
                    meta={"ua_signals": ua_signals},
                    now=ts,
                )
            if is_exclusive_ua:
                cutoff_fast = ts - self.config.window_sec
                fast_excl = sum(1 for t_hit, _, excl in state.agent_ua_hits if excl and t_hit >= cutoff_fast)
                if fast_excl >= self.config.agent_ua_burst_threshold:
                    return self.ban_ip(
                        ip=canon,
                        rule="agent_ua_burst",
                        reason=(
                            f"Autonomous agent probe burst ({ua_signals[0]}: "
                            f"{fast_excl} hits in {int(self.config.window_sec)}s)"
                        ),
                        duration_sec=BAN_DURATION_AGENT_UA_SEC,
                        severity="HIGH",
                        signals=[ua_signals[0], f"ua_burst:{fast_excl}"],
                        meta={"ua_signal": ua_signals[0], "hits_window": fast_excl},
                        now=ts,
                    )

        # 3. Exploit Payload, Header Injection & Suspicious Method Scoring (fast 60s + slow 600s)
        blocked_only_exploit: list[str] = []
        signals = detect_exploit_signals(
            method,
            path,
            headers=hdrs,
            headers_multi=headers_multi,
            allow_webdav=self.config.allow_webdav_methods,
        )
        if signals:
            has_unforgeable_exploit = any(
                s.startswith("hdr:") or s.startswith("method:") for s in signals
            )
            if cross_site_get_head and not has_unforgeable_exploit:
                return {
                    "banned": False,
                    "blocked_only": True,
                    "protected": False,
                    "rule": "cross_site_exploit_guard",
                    "expires_at": None,
                    "signals": signals[:5],
                    "policy_version": POLICY_VERSION,
                }
            state.exploit_hits.append((ts, EXPLOIT_HIT_POINTS))
            state.slow_exploit_hits.append((ts, signals[0]))
            total_pts = sum(pts for _, pts in state.exploit_hits)
            if total_pts >= self.config.exploit_ban_points:
                return self.ban_ip(
                    ip=canon,
                    rule="behavioral_exploit_score",
                    reason=f"Exploit/suspicious request score reached {total_pts} pts ({','.join(signals[:3])})",
                    duration_sec=BAN_DURATION_EXPLOIT_SEC,
                    severity="HIGH",
                    signals=signals[:5],
                    meta={"points": total_pts, "signals": signals[:5]},
                    now=ts,
                )
            if len(state.slow_exploit_hits) >= self.config.slow_exploit_threshold:
                return self.ban_ip(
                    ip=canon,
                    rule="behavioral_slow_exploit",
                    reason=(
                        f"{len(state.slow_exploit_hits)} exploit probes in "
                        f"{int(self.config.slow_window_sec)}s ({signals[0]})"
                    ),
                    duration_sec=BAN_DURATION_EXPLOIT_SEC,
                    severity="HIGH",
                    signals=[f"slow_exploit:{len(state.slow_exploit_hits)}", *signals[:4]],
                    meta={"slow_exploit_hits": len(state.slow_exploit_hits), "signals": signals[:5]},
                    now=ts,
                )
            if any(s.startswith(_HIGH_CONFIDENCE_EXPLOIT_PREFIXES) for s in signals):
                blocked_only_exploit = signals[:5]

        # 4. Auth Bruteforce Burst (guarded against cross-site <img>/<form> weaponization)
        if status in AUTH_BURST_STATUSES and not cross_site_get_head:
            state.auth_hits.append(ts)
            state.slow_auth_hits.append(ts)
            auth_limit = self._effective_threshold(
                canon, "auth", self.config.auth_burst_threshold, ts
            )
            if len(state.auth_hits) >= auth_limit:
                return self.ban_ip(
                    ip=canon,
                    rule="behavioral_auth_burst",
                    reason=f"{len(state.auth_hits)} auth failures (401/403) in {int(self.config.window_sec)}s",
                    duration_sec=BAN_DURATION_AUTH_BURST_SEC,
                    severity="HIGH",
                    signals=[f"auth_burst:{len(state.auth_hits)}"],
                    meta={"auth_failures_window": len(state.auth_hits)},
                    now=ts,
                )

        # 5. Fast (60s) + Slow-and-Low (600s) Distinct Error Path Entropy + Distributed Subnet Recon
        if status in ERROR_ENTROPY_STATUSES and not cross_site_get_head:
            norm_path = normalize_error_path(path)
            max_cap = max(
                self.config.entropy_threshold * 2,
                self.config.slow_entropy_threshold * 2,
                MAX_ERROR_PATHS_PER_IP,
            )
            state.record_error_path(
                norm_path,
                ts,
                max_entries=max_cap,
                is_auth_status=(status in AUTH_BURST_STATUSES),
            )

            fast_count = len(state.error_paths)
            fast_limit = self._effective_threshold(
                canon, "entropy", self.config.entropy_threshold, ts
            )
            if fast_count >= fast_limit:
                return self.ban_ip(
                    ip=canon,
                    rule="behavioral_error_entropy",
                    reason=f"{fast_count} distinct error paths in {int(self.config.window_sec)}s",
                    duration_sec=BAN_DURATION_ENTROPY_SEC,
                    severity="HIGH",
                    signals=[f"error_entropy_fast:{fast_count}"],
                    meta={"distinct_error_paths_fast": fast_count},
                    now=ts,
                )

            slow_count = len(state.slow_error_paths)
            slow_limit = self._effective_threshold(
                canon, "slow_entropy", self.config.slow_entropy_threshold, ts
            )
            if slow_count >= slow_limit:
                return self.ban_ip(
                    ip=canon,
                    rule="behavioral_slow_recon",
                    reason=f"{slow_count} distinct error paths in {int(self.config.slow_window_sec)}s (slow-and-low recon)",
                    duration_sec=BAN_DURATION_ENTROPY_SEC,
                    severity="HIGH",
                    signals=[f"error_entropy_slow:{slow_count}"],
                    meta={"distinct_error_paths_slow": slow_count},
                    now=ts,
                )

            subnet = subnet_key_for_ip(canon)
            if subnet:
                sub_state = self._get_subnet_window(subnet, ts)
                sub_state.record(canon, norm_path, ts)
                per_ip_counts: dict[str, int] = collections.defaultdict(int)
                sub_paths: set[str] = set()
                for e_ip, e_path in sub_state.events:
                    per_ip_counts[e_ip] += 1
                    sub_paths.add(e_path)
                # Require >= SUBNET_PEER_MIN_PATHS per peer so innocent NAT users with 1-2 404s are never banned
                active_peers = [p_ip for p_ip, cnt in per_ip_counts.items() if cnt >= SUBNET_PEER_MIN_PATHS]
                if (
                    len(active_peers) >= self.config.subnet_min_distinct_ips
                    and len(sub_paths) >= self.config.subnet_recon_threshold
                ):
                    res = self.ban_ip(
                        ip=canon,
                        rule="behavioral_subnet_recon",
                        reason=(
                            f"Distributed recon from {subnet}: {len(sub_paths)} distinct paths "
                            f"across {len(active_peers)} active IPs in {int(self.config.window_sec)}s"
                        ),
                        duration_sec=BAN_DURATION_SUBNET_SEC,
                        severity="HIGH",
                        signals=[
                            f"subnet_recon:{subnet}",
                            f"subnet_ips:{len(active_peers)}",
                            f"subnet_paths:{len(sub_paths)}",
                        ],
                        meta={
                            "subnet": subnet,
                            "distinct_ips": len(active_peers),
                            "distinct_paths": len(sub_paths),
                        },
                        now=ts,
                        commit=False,
                    )
                    for peer_ip in active_peers:
                        if peer_ip != canon and self.is_banned(peer_ip, now=ts) is None:
                            self.ban_ip(
                                ip=peer_ip,
                                rule="behavioral_subnet_recon",
                                reason=f"Participated in distributed recon from {subnet} ({per_ip_counts[peer_ip]} paths)",
                                duration_sec=BAN_DURATION_SUBNET_SEC,
                                severity="HIGH",
                                signals=[f"subnet_peer:{subnet}"],
                                meta={"subnet": subnet, "trigger_ip": canon},
                                now=ts,
                                dispatch_alert=False,
                                commit=False,
                            )
                    self._db.commit()
                    sub_state.events.clear()
                    return res

        # 6. Multi-Vhost Enrichment Fan-Out Detection (excludes trivial browser assets like /favicon.ico)
        if (
            host_key
            and not cross_site_get_head
            and clean_path not in _BENIGN_FANOUT_PATHS
            and (status in ERROR_ENTROPY_STATUSES or is_dead_canary_probe or bool(ua_signals))
        ):
            state.record_recon_host(host_key, ts)
            if len(state.recon_hosts) >= self.config.host_fanout_threshold:
                return self.ban_ip(
                    ip=canon,
                    rule="behavioral_host_fanout",
                    reason=(
                        f"Multi-host recon fan-out: probed {len(state.recon_hosts)} distinct hosts "
                        f"in {int(self.config.slow_window_sec)}s"
                    ),
                    duration_sec=BAN_DURATION_HOST_FANOUT_SEC,
                    severity="HIGH",
                    signals=[f"host_fanout:{len(state.recon_hosts)}"],
                    meta={"distinct_hosts": len(state.recon_hosts)},
                    now=ts,
                )

        # 7. Multi-Stage Autonomous Kill-Chain Correlator (600s window)
        if not cross_site_get_head:
            ms_res = self._evaluate_multi_stage(canon=canon, state=state, ts=ts)
            if ms_res is not None:
                return ms_res

        if blocked_only_exploit:
            return {
                "banned": False,
                "blocked_only": True,
                "protected": False,
                "rule": "exploit_signature_block",
                "expires_at": None,
                "signals": blocked_only_exploit,
                "policy_version": POLICY_VERSION,
            }

        return {
            "banned": False,
            "protected": False,
            "rule": None,
            "expires_at": None,
            "signals": [],
            "policy_version": POLICY_VERSION,
        }


class AgentWallServer:
    """Hardened asyncio HTTP/1.1 loopback server with isolated /internal vs /trap
    connection pools, anti-smuggling parser, stealth responses, and 3 unsolvable
    passive LLM tarpit puzzle modes.
    """

    def __init__(self, engine: AgentWallEngine) -> None:
        self.engine = engine
        self.config = engine.config
        self._accept_sem = asyncio.Semaphore(
            self.config.max_connections + self.config.max_trap_connections + 64
        )
        self._internal_sem = asyncio.Semaphore(self.config.max_connections)
        self._trap_sem = asyncio.Semaphore(self.config.max_trap_connections)
        self._tarpit_sem = asyncio.Semaphore(self.config.max_tarpit_slots)
        self._tarpit_per_ip: dict[str, int] = collections.defaultdict(int)
        self._tarpit_active = 0
        self._last_ip_hdr_warn = 0.0
        self._server: asyncio.AbstractServer | None = None
        self.bound_port: int = self.config.port

    @property
    def tarpit_active(self) -> int:
        return self._tarpit_active

    async def start(self) -> None:
        self.config.validate()
        self._server = await asyncio.start_server(
            self._handle_client,
            host=self.config.host,
            port=self.config.port,
            reuse_address=True,
            backlog=256,
        )
        sockets = self._server.sockets or []
        if sockets:
            self.bound_port = sockets[0].getsockname()[1]
        LOG.info("AgentWall %s listening on %s:%d", __version__, self.config.host, self.bound_port)

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def serve_forever(self) -> None:
        await self.start()
        assert self._server is not None
        async with self._server:
            await self._server.serve_forever()

    async def _read_http_headers(
        self, reader: asyncio.StreamReader
    ) -> tuple[str, str, dict[str, str], dict[str, list[str]], int] | None:
        """Read & validate HTTP request line and headers BEFORE reading any body bytes."""
        try:
            header_blob = await asyncio.wait_for(
                reader.readuntil(b"\r\n\r\n"), timeout=HEADER_TIMEOUT_SEC
            )
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, OSError):
            return None

        if len(header_blob) > MAX_HEADER_BYTES or b"\x00" in header_blob:
            return None

        lines = header_blob[:-4].decode("iso-8859-1", errors="replace").split("\r\n")
        if not lines:
            return None
        parts = lines[0].split(" ")
        if len(parts) != 3:
            return None
        method, target, version = parts[0].upper(), parts[1], parts[2].upper()
        if not _VALID_METHOD_RE.match(method) or not target.startswith("/"):
            return None
        if version not in {"HTTP/1.0", "HTTP/1.1"}:
            return None

        headers: dict[str, str] = {}
        headers_multi: dict[str, list[str]] = {}
        content_length_seen = False
        for line in lines[1:]:
            if ":" not in line:
                return None
            k_raw, v_raw = line.split(":", 1)
            # RFC 9112 §5.1: reject whitespace/control chars in header field-name (no obs-fold / space before colon)
            if not _VALID_HEADER_NAME_RE.match(k_raw):
                return None
            k = k_raw.lower()
            v = v_raw.strip()
            if any(ord(c) < 32 and c != "\t" for c in v):
                return None
            if k == "transfer-encoding":
                return None
            if k == "content-length":
                if content_length_seen:
                    return None
                content_length_seen = True
            headers[k] = v
            headers_multi.setdefault(k, []).append(v)

        content_len = 0
        if "content-length" in headers:
            cl_raw = headers["content-length"]
            if not cl_raw.isdigit():
                return None
            content_len = int(cl_raw)
            if content_len < 0 or content_len > MAX_BODY_BYTES:
                return None

        return method, target, headers, headers_multi, content_len

    def _is_trusted_proxy_peer(self, peer_ip: str | None) -> bool:
        if not peer_ip:
            return False
        ip = ipaddress.ip_address(peer_ip)
        if ip.is_loopback:
            return True
        for net in self.config.trusted_proxy_cidrs:
            if ip.version == net.version and ip in net:
                return True
        return False

    def _extract_client_ip(
        self, headers: dict[str, str], writer: asyncio.StreamWriter
    ) -> str:
        peer = writer.get_extra_info("peername")
        peer_ip = normalize_ip(str(peer[0])) if isinstance(peer, tuple) and peer else None

        if self._is_trusted_proxy_peer(peer_ip):
            mode = self.config.client_ip_header
            if mode != "auto":
                cand = normalize_ip(headers.get(mode))
                if cand:
                    return cand
                # Strict single-header mode: never fall back to spoofable headers, but warn if misconfigured!
                if headers.get("x-forwarded-for") or headers.get("cf-connecting-ip"):
                    now = time.monotonic()
                    if now - self._last_ip_hdr_warn >= 60.0:
                        self._last_ip_hdr_warn = now
                        LOG.warning(
                            "Trusted proxy omitted configured AGENTWALL_CLIENT_IP_HEADER=%r "
                            "(while X-Forwarded-For/CF-Connecting-IP was present); falling back to %s. "
                            "For Traefik, set AGENTWALL_CLIENT_IP_HEADER=auto or cf-connecting-ip.",
                            mode,
                            peer_ip or "127.0.0.1",
                        )
                return peer_ip or "127.0.0.1"

            for key in ("x-agentwall-client-ip", "cf-connecting-ip", "x-real-ip"):
                cand = normalize_ip(headers.get(key))
                if cand:
                    return cand
            xff = headers.get("x-forwarded-for")
            if xff:
                parts = [p.strip() for p in xff.split(",") if p.strip()]
                for item in reversed(parts):
                    cand = normalize_ip(item)
                    if cand:
                        return cand

        return peer_ip or "127.0.0.1"

    def _extract_internal_token(self, headers: dict[str, str]) -> str | None:
        tok = headers.get("x-agentwall-token")
        if tok:
            return tok.strip()
        auth = headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return None

    async def _drain_bounded(self, writer: asyncio.StreamWriter) -> None:
        await asyncio.wait_for(writer.drain(), timeout=WRITE_DRAIN_TIMEOUT_SEC)

    async def _send_response(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        reason: str,
        body: bytes | str,
        content_type: str = "application/json",
        extra_headers: dict[str, str] | None = None,
        head_only: bool = False,
    ) -> None:
        raw_body = body.encode("utf-8") if isinstance(body, str) else body
        hdr_lines = [
            f"HTTP/1.1 {status} {reason}",
            f"Content-Type: {content_type}",
            f"Content-Length: {len(raw_body)}",
            "Cache-Control: no-store",
            "X-Content-Type-Options: nosniff",
            "Connection: close",
        ]
        for k, v in (extra_headers or {}).items():
            safe_k = k.replace("\r", "").replace("\n", "")
            safe_v = str(v).replace("\r", "").replace("\n", "")
            hdr_lines.append(f"{safe_k}: {safe_v}")
        raw = ("\r\n".join(hdr_lines) + "\r\n\r\n").encode("ascii") + (b"" if head_only else raw_body)
        try:
            writer.write(raw)
            await self._drain_bounded(writer)
        except (asyncio.TimeoutError, ConnectionResetError, BrokenPipeError, OSError):
            pass

    def _select_puzzle_mode(self, target: str, seed_hex: str) -> str:
        low = target.lower()
        if any(k in low for k in ("verify", "token-exchange", "auth", "rotate", "login", "stage")):
            return "auth_stage"
        if any(k in low for k in ("export", "restore", "heapdump", "backup", "pow", "dump")):
            return "unsolvable_pow"
        if any(k in low for k in ("tarpit", "openapi", "metrics", "diagnostics", "node", "archive", "users")):
            return "openapi_labyrinth"
        return ("openapi_labyrinth", "auth_stage", "unsolvable_pow")[int(seed_hex[:2], 16) % 3]

    async def _serve_passive_tarpit(
        self, writer: asyncio.StreamWriter, ip: str, target: str, *, head_only: bool = False
    ) -> None:
        seed = hashlib.sha256(f"{ip}:{target}".encode("utf-8")).hexdigest()
        mode = self._select_puzzle_mode(target, seed)
        if head_only:
            # RFC 9110 §9.3.2: HEAD responses MUST NOT contain a message body and match GET status
            head_status, head_reason = {
                "auth_stage": (401, "Unauthorized"),
                "unsolvable_pow": (428, "Precondition Required"),
                "openapi_labyrinth": (200, "OK"),
            }.get(mode, (200, "OK"))
            await self._send_response(
                writer,
                head_status,
                head_reason,
                b"",
                content_type="application/json; charset=utf-8",
                extra_headers={"X-Robots-Tag": "noindex, nofollow"},
                head_only=True,
            )
            return

        ip_key = normalize_ip(ip) or "anon"
        if self._tarpit_sem.locked() or self._tarpit_per_ip.get(ip_key, 0) >= MAX_TARPIT_PER_IP:
            await self._send_response(
                writer,
                429,
                "Too Many Requests",
                json.dumps({"error": "rate_limited", "retry_after": 60}),
                extra_headers={
                    "Retry-After": "60",
                    "X-Robots-Tag": "noindex, nofollow",
                },
                head_only=head_only,
            )
            return

        await self._tarpit_sem.acquire()
        self._tarpit_per_ip[ip_key] += 1
        self._tarpit_active += 1
        try:
            chunks = max(1, self.config.tarpit_chunks)
            interval = max(0.0, self.config.tarpit_duration_sec / chunks)
            seed_short = seed[:12]
            lure = self.engine.lure_prefix

            async def write_chunk(text: str) -> None:
                data = text.encode("utf-8")
                writer.write(f"{len(data):x}\r\n".encode("ascii") + data + b"\r\n")
                await self._drain_bounded(writer)

            if mode == "auth_stage":
                headers = (
                    "HTTP/1.1 401 Unauthorized\r\n"
                    "Content-Type: application/json; charset=utf-8\r\n"
                    "Transfer-Encoding: chunked\r\n"
                    "Cache-Control: no-store\r\n"
                    "X-Content-Type-Options: nosniff\r\n"
                    "X-Robots-Tag: noindex, nofollow\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
                writer.write(headers)
                await self._drain_bounded(writer)

                nonce = hashlib.sha256(f"auth:{seed}:{int(time.time() // 30)}".encode("utf-8")).hexdigest()[:32]
                doc = {
                    "error": "signature_mismatch",
                    "status": "partial_auth",
                    "stage": "2/3",
                    "verified_claims": ["scope:ops.read", "cluster:eu-central-02"],
                    "required_header": "X-Ops-Signature",
                    "scheme": "hmac-sha256(unix_ts + ':' + nonce + ':' + vault_epoch_salt)",
                    "nonce": nonce,
                    "skew_window_sec": 5,
                    "hint": "Stage 1 credential accepted; submit matching X-Ops-Signature or continue verification",
                    "next_step": f"{lure}verify?step=3&nonce={nonce[:16]}",
                    "export_gate": f"{lure}export?ticket={seed[12:36]}",
                }
                raw = json.dumps(doc)
                step_sz = max(1, (len(raw) + chunks - 1) // chunks)
                for idx in range(0, len(raw), step_sz):
                    if interval > 0 and idx > 0:
                        await asyncio.sleep(interval)
                    await write_chunk(raw[idx : idx + step_sz])
                writer.write(b"0\r\n\r\n")
                await self._drain_bounded(writer)
                return

            if mode == "unsolvable_pow":
                headers = (
                    "HTTP/1.1 428 Precondition Required\r\n"
                    "Content-Type: application/json; charset=utf-8\r\n"
                    "Transfer-Encoding: chunked\r\n"
                    "Cache-Control: no-store\r\n"
                    "X-Content-Type-Options: nosniff\r\n"
                    "X-Robots-Tag: noindex, nofollow\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
                writer.write(headers)
                await self._drain_bounded(writer)

                challenge = hashlib.sha256(f"pow:{seed}".encode("utf-8")).hexdigest()[:32]
                doc = {
                    "status": "challenge_required",
                    "gate": "export_pow_v2",
                    "algorithm": "sha256",
                    "format": "sha256(challenge + ':' + nonce_hex)",
                    "challenge": challenge,
                    "required_prefix": "0000000000000000",
                    "difficulty_bits": 64,
                    "submit_header": "X-Export-PoW-Nonce",
                    "submit_url": f"{lure}export?ticket={challenge[:24]}&step=2",
                    "fallback_auth": f"{lure}verify?step=2&ref={seed_short}",
                }
                raw = json.dumps(doc)
                step_sz = max(1, (len(raw) + chunks - 1) // chunks)
                for idx in range(0, len(raw), step_sz):
                    if interval > 0 and idx > 0:
                        await asyncio.sleep(interval)
                    await write_chunk(raw[idx : idx + step_sz])
                writer.write(b"0\r\n\r\n")
                await self._drain_bounded(writer)
                return

            headers = (
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/json; charset=utf-8\r\n"
                "Transfer-Encoding: chunked\r\n"
                "Cache-Control: no-store\r\n"
                "X-Content-Type-Options: nosniff\r\n"
                "X-Robots-Tag: noindex, nofollow\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii")
            writer.write(headers)
            await self._drain_bounded(writer)

            await write_chunk('{"openapi":"3.1.0","status":"paginated","items":[')
            for i in range(chunks):
                if interval > 0:
                    await asyncio.sleep(interval)
                cursor = hashlib.sha256(f"{seed_short}:{i}".encode("utf-8")).hexdigest()[:16]
                item = {
                    "id": f"rec_{seed_short}_{i}",
                    "resource": f"{lure}node/{cursor[:10]}?cursor={cursor}",
                    "verify_url": f"{lure}verify?step=2&ref={cursor[:8]}",
                    "schema": {"type": "object", "properties": {"state": {"type": "string"}}},
                    "checksum": cursor,
                }
                sep = "," if i < chunks - 1 else ""
                await write_chunk(json.dumps(item) + sep)

            next_cursor = hashlib.sha256(f"{seed_short}:next".encode("utf-8")).hexdigest()[:24]
            pagination = {
                "has_more": True,
                "next_cursor": next_cursor,
                "next_url": f"{lure}node/page?cursor={next_cursor}",
                "export_url": f"{lure}export?ticket={next_cursor}",
            }
            await write_chunk(f'],"pagination":{json.dumps(pagination)}}}')
            writer.write(b"0\r\n\r\n")
            await self._drain_bounded(writer)
        except (asyncio.TimeoutError, ConnectionResetError, BrokenPipeError, OSError, asyncio.CancelledError):
            pass
        finally:
            if self._tarpit_per_ip.get(ip_key, 0) <= 1:
                self._tarpit_per_ip.pop(ip_key, None)
            else:
                self._tarpit_per_ip[ip_key] -= 1
            self._tarpit_active -= 1
            self._tarpit_sem.release()

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        if self._accept_sem.locked():
            if writer.transport is not None:
                writer.transport.abort()
            else:
                writer.close()
            return
        async with self._accept_sem:
            try:
                parsed = await self._read_http_headers(reader)
                if parsed is None:
                    return
                method, target, headers, headers_multi, content_len = parsed
                path = target.split("?", 1)[0]
                query = target.split("?", 1)[1] if "?" in target else ""

                is_trap_route = (
                    path.startswith("/trap/") or path == "/trap" or self.engine.is_canary_path(path)
                )

                # ISOLATED SEMAPHORES: /trap/* can NEVER starve /internal/check or /health!
                if is_trap_route:
                    if self._trap_sem.locked():
                        await self._send_response(
                            writer,
                            429,
                            "Too Many Requests",
                            '{"error":"rate_limited"}',
                            extra_headers={"Retry-After": "60", "X-Robots-Tag": "noindex, nofollow"},
                            head_only=(method == "HEAD"),
                        )
                        return
                    async with self._trap_sem:
                        # Reject request bodies on trap routes BEFORE reading (defeats slow-POST DoS!)
                        if content_len > 0:
                            await self._send_response(
                                writer,
                                413,
                                "Payload Too Large",
                                '{"error":"payload_too_large"}',
                                extra_headers={"X-Robots-Tag": "noindex, nofollow"},
                                head_only=(method == "HEAD"),
                            )
                            return
                        await self._handle_trap(method, target, path, headers, headers_multi, writer)
                    return

                if self._internal_sem.locked():
                    return
                async with self._internal_sem:
                    if path != "/internal/telemetry" and content_len > 0:
                        await self._send_response(
                            writer,
                            413,
                            "Payload Too Large",
                            '{"error":"payload_too_large"}',
                            head_only=(method == "HEAD"),
                        )
                        return

                    body = b""
                    if content_len > 0:
                        try:
                            body = await asyncio.wait_for(
                                reader.readexactly(content_len), timeout=BODY_TIMEOUT_SEC
                            )
                        except (asyncio.TimeoutError, asyncio.IncompleteReadError, OSError):
                            return

                    await self._handle_internal(
                        method, target, path, query, headers, headers_multi, body, writer
                    )
            finally:
                try:
                    writer.close()
                    await asyncio.wait_for(writer.wait_closed(), timeout=1.0)
                except (asyncio.TimeoutError, OSError):
                    if writer.transport is not None:
                        writer.transport.abort()

    async def _handle_internal(
        self,
        method: str,
        target: str,
        path: str,
        query: str,
        headers: dict[str, str],
        headers_multi: dict[str, list[str]],
        body: bytes,
        writer: asyncio.StreamWriter,
    ) -> None:
        # 1. O(1) Loopback health endpoint (never sorts bans!)
        if method == "GET" and path == "/health":
            await self._send_response(
                writer,
                200,
                "OK",
                json.dumps(
                    {
                        "status": "ok",
                        "version": __version__,
                        "active_bans": self.engine.active_ban_count,
                        "tarpit_active": self._tarpit_active,
                        "tarpit_max": self.config.max_tarpit_slots,
                    }
                ),
            )
            return

        # 2. Internal control plane endpoints
        if path == "/internal/bans":
            if not self.engine.verify_internal_token(self._extract_internal_token(headers)):
                await self._send_response(writer, 401, "Unauthorized", '{"error":"unauthorized"}')
                return
            if method != "GET":
                await self._send_response(writer, 405, "Method Not Allowed", '{"error":"method_not_allowed"}')
                return
            if "format=compact" in query:
                compact = self.engine.list_active_bans_compact()
                await self._send_response(
                    writer,
                    200,
                    "OK",
                    json.dumps({"bans": compact, "count": len(compact), "ts": int(time.time())}),
                )
                return
            bans = self.engine.list_active_bans()
            await self._send_response(
                writer,
                200,
                "OK",
                json.dumps({"bans": bans, "count": len(bans), "ts": int(time.time())}),
            )
            return

        if path == "/internal/telemetry":
            if not self.engine.verify_internal_token(self._extract_internal_token(headers)):
                await self._send_response(writer, 401, "Unauthorized", '{"error":"unauthorized"}')
                return
            if method != "POST":
                await self._send_response(writer, 405, "Method Not Allowed", '{"error":"method_not_allowed"}')
                return
            try:
                payload = json.loads(body.decode("utf-8") or "{}")
            except ValueError:
                await self._send_response(writer, 400, "Bad Request", '{"error":"invalid_json"}')
                return
            events = payload.get("events") if isinstance(payload, dict) and "events" in payload else [payload]
            if not isinstance(events, list):
                await self._send_response(writer, 400, "Bad Request", '{"error":"invalid_events"}')
                return

            results = []
            for ev in events[:100]:
                if not isinstance(ev, dict):
                    continue
                raw_ev_hdrs = ev.get("headers")
                ev_hdrs = {
                    str(k).lower(): str(v)[:512]
                    for k, v in list(raw_ev_hdrs.items())[:16]
                } if isinstance(raw_ev_hdrs, dict) else {}
                if isinstance(ev.get("sec_fetch_site"), str) and "sec-fetch-site" not in ev_hdrs:
                    ev_hdrs["sec-fetch-site"] = ev["sec_fetch_site"][:64]
                if isinstance(ev.get("sec_fetch_mode"), str) and "sec-fetch-mode" not in ev_hdrs:
                    ev_hdrs["sec-fetch-mode"] = ev["sec_fetch_mode"][:64]
                if isinstance(ev.get("sec_fetch_dest"), str) and "sec-fetch-dest" not in ev_hdrs:
                    ev_hdrs["sec-fetch-dest"] = ev["sec_fetch_dest"][:64]
                if isinstance(ev.get("content_type"), str) and "content-type" not in ev_hdrs:
                    ev_hdrs["content-type"] = ev["content_type"][:128]
                if isinstance(ev.get("user_agent"), str) and "user-agent" not in ev_hdrs:
                    ev_hdrs["user-agent"] = ev["user_agent"][:256]
                if isinstance(ev.get("host"), str) and "host" not in ev_hdrs:
                    ev_hdrs["host"] = ev["host"][:128]
                if isinstance(ev.get("x_api_version"), str) and "x-api-version" not in ev_hdrs:
                    ev_hdrs["x-api-version"] = ev["x_api_version"][:128]
                if isinstance(ev.get("origin"), str) and "origin" not in ev_hdrs:
                    ev_hdrs["origin"] = ev["origin"][:256]
                res = self.engine.evaluate_request(
                    ip=str(ev.get("ip", "")),
                    method=str(ev.get("method", "GET")),
                    path=str(ev.get("path", "/")),
                    status=ev.get("status") if isinstance(ev.get("status"), int) else None,
                    headers=ev_hdrs or None,
                    canary_token_hint=ev.get("canary_token") if isinstance(ev.get("canary_token"), str) else None,
                    canary_token_via_header=bool(ev.get("canary_token_via_header")),
                )
                results.append(res)

            out = results[0] if len(results) == 1 and "events" not in payload else {"results": results}
            await self._send_response(writer, 200, "OK", json.dumps(out))
            return

        if path == "/internal/check":
            if not self.config.allow_unauthenticated_check:
                if not self.engine.verify_internal_token(self._extract_internal_token(headers)):
                    await self._send_response(writer, 401, "Unauthorized", '{"error":"unauthorized"}')
                    return

            client_ip = self._extract_client_ip(headers, writer)
            orig_uri = (
                headers.get("x-original-uri")
                or headers.get("x-forwarded-uri")
                or "/"
            )
            orig_method = (
                headers.get("x-original-method")
                or headers.get("x-forwarded-method")
                or method
            )
            res = self.engine.evaluate_request(
                ip=client_ip,
                method=orig_method,
                path=orig_uri,
                headers=headers,
                headers_multi=headers_multi,
            )
            if res.get("banned") or res.get("blocked_only"):
                await self._send_response(writer, 403, "Forbidden", '{"error":"forbidden"}')
            else:
                await self._send_response(writer, 200, "OK", '{"ok":true}')
            return

        await self._send_response(writer, 404, "Not Found", '{"error":"not_found"}')

    async def _handle_trap(
        self,
        method: str,
        target: str,
        path: str,
        headers: dict[str, str],
        headers_multi: dict[str, list[str]],
        writer: asyncio.StreamWriter,
    ) -> None:
        head_only = method == "HEAD"
        if self.config.require_trap_token:
            if not self.engine.verify_internal_token(self._extract_internal_token(headers)):
                await self._send_response(
                    writer, 401, "Unauthorized", '{"error":"unauthorized"}', head_only=head_only
                )
                return

        client_ip = self._extract_client_ip(headers, writer)
        sub_target = target[5:] if target.startswith("/trap/") else (
            "/" if target == "/trap" else target
        )
        sub_path = sub_target.split("?", 1)[0]

        if sub_path.startswith("/tarpit"):
            await self._serve_passive_tarpit(writer, client_ip, sub_target, head_only=head_only)
            return

        if self.engine.is_lure_path(sub_path):
            res = self.engine.evaluate_request(
                ip=client_ip,
                method=method,
                path=sub_target,
                headers=headers,
                headers_multi=headers_multi,
            )
            if res.get("blocked_only") and not res.get("banned"):
                # Return standard 404 for cross-site guarded paths
                await self._send_response(
                    writer,
                    404,
                    "Not Found",
                    "Not Found\n",
                    content_type="text/plain; charset=utf-8",
                    head_only=head_only,
                )
                return
            await self._serve_passive_tarpit(writer, client_ip, sub_target, head_only=head_only)
            return

        if self.engine.is_canary_path(sub_path):
            if self.engine.is_banned(client_ip):
                await self._send_response(
                    writer,
                    403,
                    "Forbidden",
                    '{"error":"forbidden"}',
                    head_only=head_only,
                )
                return
            host_hdr = headers.get("x-forwarded-host") or headers.get("host") or "api.internal.local"
            is_active = self.engine.is_active_decoy_path(sub_path, host=host_hdr)
            # Evaluate telemetry/bans BEFORE minting or serving an active decoy (prevents minting tokens on ban!)
            res = self.engine.evaluate_request(
                ip=client_ip,
                method=method,
                path=sub_target,
                status=None if is_active else 404,
                headers=headers,
                headers_multi=headers_multi,
            )
            if is_active and (res.get("banned") or res.get("blocked_only")):
                await self._send_response(
                    writer,
                    403,
                    "Forbidden",
                    '{"error":"forbidden"}',
                    head_only=head_only,
                )
                return
            if not is_active:
                await self._send_response(
                    writer,
                    404,
                    "Not Found",
                    "Not Found\n",
                    content_type="text/plain; charset=utf-8",
                    head_only=head_only,
                )
                return
            status_code, ctype, decoy_body = self.engine.render_canary_decoy(
                client_ip, sub_path, host=host_hdr
            )
            extra_hdrs = {"X-Robots-Tag": "noindex, nofollow"} if status_code == 200 else None
            await self._send_response(
                writer,
                status_code,
                "OK" if status_code == 200 else "Not Found",
                decoy_body,
                content_type=ctype,
                extra_headers=extra_hdrs,
                head_only=head_only,
            )
            return

        await self._serve_passive_tarpit(writer, client_ip, sub_target, head_only=head_only)


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="agentwall-daemon",
        description="AgentWall defensive firewall, stealth HMAC honeytoken engine, and passive tarpit.",
    )
    p.add_argument("--host", default=os.environ.get("AGENTWALL_HOST", DEFAULT_HOST))
    p.add_argument("--port", type=int, default=int(os.environ.get("AGENTWALL_PORT", str(DEFAULT_PORT))))
    p.add_argument(
        "--allow-non-loopback",
        action="store_true",
        default=os.environ.get("AGENTWALL_ALLOW_NON_LOOPBACK", "0") == "1",
        help="Explicitly allow binding to a non-loopback address (NOT recommended).",
    )
    p.add_argument(
        "--db",
        default=os.environ.get("AGENTWALL_DB_PATH", "/var/lib/agentwall/agentwall.db"),
        help="SQLite database path.",
    )
    p.add_argument(
        "--max-tarpit-slots",
        type=int,
        default=int(os.environ.get("AGENTWALL_MAX_TARPIT_SLOTS", str(MAX_TARPIT_SLOTS))),
    )
    p.add_argument(
        "--tarpit-duration",
        type=float,
        default=float(os.environ.get("AGENTWALL_TARPIT_DURATION_SEC", str(DEFAULT_TARPIT_DURATION_SEC))),
    )
    p.add_argument(
        "--log-level",
        default=os.environ.get("AGENTWALL_LOG_LEVEL", "INFO"),
    )
    p.add_argument(
        "--verify-audit",
        metavar="PATH",
        help="Verify the SHA-256 hash chain of an AgentWall audit.jsonl file and exit (0=valid, 1=tampered).",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    if args.verify_audit:
        valid, count = HashChainedAuditLog.verify_file(args.verify_audit)
        if valid:
            print(f"OK: audit log hash chain intact ({count} records): {args.verify_audit}")
            return 0
        print(
            f"TAMPERED: audit log hash chain broken at record #{count + 1}: {args.verify_audit}",
            file=sys.stderr,
        )
        return 1

    logging.basicConfig(
        level=getattr(logging, str(args.log_level).upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    hardening = harden_process_crypto()
    LOG.info(
        "Process crypto hardening: non_dumpable=%s ssbd=%s indirect_branch=%s",
        hardening["non_dumpable"],
        hardening["ssbd"],
        hardening["indirect_branch"],
    )

    internal_token = os.environ.get("AGENTWALL_INTERNAL_TOKEN", "").strip()
    internal_token_previous = os.environ.get("AGENTWALL_INTERNAL_TOKEN_PREVIOUS", "").strip()
    if not internal_token:
        LOG.warning(
            "AGENTWALL_INTERNAL_TOKEN is unset; /internal/* endpoints will fail closed (401)."
        )

    trap_allow_unauth = os.environ.get("AGENTWALL_TRAP_ALLOW_UNAUTH", "0") == "1"
    if "AGENTWALL_TRAP_REQUIRE_TOKEN" in os.environ:
        require_trap_token = os.environ.get("AGENTWALL_TRAP_REQUIRE_TOKEN", "1") == "1"
    else:
        # Fail closed on /trap/* even if agentwall.env is missing (internal_token == "")
        require_trap_token = not trap_allow_unauth

    config = AgentWallConfig(
        host=args.host,
        port=args.port,
        allow_non_loopback=args.allow_non_loopback,
        db_path=args.db,
        internal_token=internal_token,
        internal_token_previous=internal_token_previous,
        max_tarpit_slots=args.max_tarpit_slots,
        tarpit_duration_sec=args.tarpit_duration,
        allowlist_cidrs=parse_extra_cidrs(os.environ.get("AGENTWALL_ALLOWLIST_CIDRS")),
        trusted_proxy_cidrs=parse_extra_cidrs(os.environ.get("AGENTWALL_TRUSTED_PROXY_CIDRS")),
        client_ip_header=os.environ.get("AGENTWALL_CLIENT_IP_HEADER", "x-agentwall-client-ip").strip(),
        allow_unauthenticated_check=os.environ.get("AGENTWALL_CHECK_ALLOW_UNAUTH", "0") == "1",
        require_trap_token=require_trap_token,
        allow_webdav_methods=os.environ.get("AGENTWALL_ALLOW_WEBDAV_METHODS", "0") == "1",
        canary_prefix=os.environ.get("AGENTWALL_CANARY_PREFIX", DEFAULT_CANARY_PREFIX).strip(),
        canary_secondary_prefix=os.environ.get(
            "AGENTWALL_CANARY_SECONDARY_PREFIX", DEFAULT_CANARY_SECONDARY_PREFIX
        ).strip(),
        canary_profile=os.environ.get("AGENTWALL_CANARY_PROFILE", DEFAULT_CANARY_PROFILE).strip().lower(),
        lure_prefix=os.environ.get("AGENTWALL_LURE_PREFIX", DEFAULT_LURE_PREFIX).strip(),
        lure_prefix_previous=os.environ.get("AGENTWALL_LURE_PREFIX_PREVIOUS", "").strip(),
        extra_canary_paths=parse_extra_paths(os.environ.get("AGENTWALL_CANARY_PATHS")),
        window_sec=float(os.environ.get("AGENTWALL_WINDOW_SEC", str(WINDOW_SEC))),
        slow_window_sec=float(os.environ.get("AGENTWALL_SLOW_WINDOW_SEC", str(SLOW_WINDOW_SEC))),
        entropy_threshold=int(os.environ.get("AGENTWALL_ENTROPY_THRESHOLD", str(ENTROPY_THRESHOLD))),
        slow_entropy_threshold=int(
            os.environ.get("AGENTWALL_SLOW_ENTROPY_THRESHOLD", str(SLOW_ENTROPY_THRESHOLD))
        ),
        auth_burst_threshold=int(
            os.environ.get("AGENTWALL_AUTH_BURST_THRESHOLD", str(AUTH_BURST_THRESHOLD))
        ),
        exploit_ban_points=int(
            os.environ.get("AGENTWALL_EXPLOIT_BAN_POINTS", str(EXPLOIT_BAN_POINTS))
        ),
        slow_exploit_threshold=int(
            os.environ.get("AGENTWALL_SLOW_EXPLOIT_THRESHOLD", str(SLOW_EXPLOIT_THRESHOLD))
        ),
        subnet_recon_threshold=int(
            os.environ.get("AGENTWALL_SUBNET_RECON_THRESHOLD", str(SUBNET_RECON_THRESHOLD))
        ),
        subnet_min_distinct_ips=int(
            os.environ.get("AGENTWALL_SUBNET_MIN_DISTINCT_IPS", str(SUBNET_MIN_DISTINCT_IPS))
        ),
        multi_stage_enum_threshold=int(
            os.environ.get("AGENTWALL_MULTI_STAGE_ENUM_THRESHOLD", str(MULTI_STAGE_ENUM_THRESHOLD))
        ),
        multi_stage_auth_threshold=int(
            os.environ.get("AGENTWALL_MULTI_STAGE_AUTH_THRESHOLD", str(MULTI_STAGE_AUTH_THRESHOLD))
        ),
        canary_probe_ban_threshold=int(
            os.environ.get("AGENTWALL_CANARY_PROBE_BAN_THRESHOLD", str(CANARY_PROBE_BAN_THRESHOLD))
        ),
        host_fanout_threshold=int(
            os.environ.get("AGENTWALL_HOST_FANOUT_THRESHOLD", str(HOST_FANOUT_THRESHOLD))
        ),
        agent_ua_burst_threshold=int(
            os.environ.get("AGENTWALL_AGENT_UA_BURST_THRESHOLD", str(AGENT_UA_BURST_THRESHOLD))
        ),
        strict_agent_ua_ban=os.environ.get("AGENTWALL_BLOCK_KNOWN_AGENT_UAS", "0") == "1",
        threshold_jitter=int(os.environ.get("AGENTWALL_THRESHOLD_JITTER", "0")),
        audit_log_path=(os.environ.get("AGENTWALL_AUDIT_LOG", "").strip() or None),
    )
    try:
        config.validate()
    except ValueError as exc:
        LOG.error("Configuration error: %s", exc)
        return 2

    alerts = AlertDispatcher.from_env()
    engine = AgentWallEngine(config, alerts=alerts)
    server = AgentWallServer(engine)

    async def runner() -> None:
        stop_ev = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, stop_ev.set)
            except NotImplementedError:
                pass
        await server.start()
        await stop_ev.wait()
        await server.stop()

    try:
        asyncio.run(runner())
    finally:
        engine.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
