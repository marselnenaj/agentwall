"""AgentWall defensive firewall, stealth self-verifying HMAC honeytoken engine,
multi-window & distributed-subnet behavioral anti-recon detector,
tamper-evident audit log, and self-DoS-proof passive LLM tarpit.

Zero external dependencies (Python 3.10+ stdlib only).
"""

from __future__ import annotations

import argparse
import asyncio
import collections
import dataclasses
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import signal
import sqlite3
import sys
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
    "AgentWallConfig",
    "AgentWallEngine",
    "AgentWallServer",
    "BAN_DURATION_AUTH_BURST_SEC",
    "BAN_DURATION_CANARY_SEC",
    "BAN_DURATION_ENTROPY_SEC",
    "BAN_DURATION_EXPLOIT_SEC",
    "BAN_DURATION_SUBNET_SEC",
    "DEFAULT_CANARY_PATHS",
    "DEFAULT_CANARY_PREFIX",
    "DEFAULT_CANARY_SECONDARY_PREFIX",
    "DEFAULT_LURE_PREFIX",
    "MAX_CONNECTIONS",
    "MAX_TARPIT_SLOTS",
    "is_loopback_host",
    "is_protected_ip",
    "normalize_ip",
    "subnet_key_for_ip",
    "validate_outbound_url",
]

LOG = logging.getLogger("agentwall.daemon")

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8899
MAX_CONNECTIONS = 256
MAX_TARPIT_SLOTS = 48
DEFAULT_TARPIT_DURATION_SEC = 5.0
DEFAULT_TARPIT_CHUNKS = 10

BAN_DURATION_CANARY_SEC = 7 * 86400        # 7 days
BAN_DURATION_ENTROPY_SEC = 24 * 3600       # 24 hours
BAN_DURATION_AUTH_BURST_SEC = 6 * 3600     # 6 hours
BAN_DURATION_EXPLOIT_SEC = 24 * 3600       # 24 hours
BAN_DURATION_SUBNET_SEC = 6 * 3600         # 6 hours

WINDOW_SEC = 60.0
SLOW_WINDOW_SEC = 600.0
ENTROPY_THRESHOLD = 15
SLOW_ENTROPY_THRESHOLD = 40
AUTH_BURST_THRESHOLD = 25
EXPLOIT_HIT_POINTS = 5
EXPLOIT_BAN_POINTS = 10
SUBNET_RECON_THRESHOLD = 40
SUBNET_MIN_DISTINCT_IPS = 4

MAX_HEADER_BYTES = 16384
MAX_BODY_BYTES = 65536
READ_TIMEOUT_SEC = 5.0
MAX_TRACKED_IPS = 20000
MAX_TRACKED_SUBNETS = 5000
MAX_ACTIVE_BANS = 50000

# Stealth defaults: realistic production key prefixes (NEVER spell out "canary"!)
DEFAULT_CANARY_PREFIX = "ak_live_"
DEFAULT_CANARY_SECONDARY_PREFIX = "sk_live_"
DEFAULT_LURE_PREFIX = "/_ops/v2/"
TOKEN_SALT_HEX_LEN = 8
TOKEN_TAG_HEX_LEN = 24
TOKEN_BODY_HEX_LEN = TOKEN_SALT_HEX_LEN + TOKEN_TAG_HEX_LEN  # 32 hex chars

_VALID_PREFIX_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{2,23}_$")
_VALID_METHOD_RE = re.compile(r"^[A-Z]{2,16}$")

DEFAULT_CANARY_PATHS: frozenset[str] = frozenset(
    {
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
    }
)

SUSPICIOUS_METHODS: frozenset[str] = frozenset(
    {"TRACE", "PROPFIND", "CONNECT", "TRACK", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "DEBUG"}
)

EXPLOIT_PATTERNS: tuple[str, ...] = (
    "../",
    "%2e%2e",
    "${jndi:",
    "union select",
    "<script",
    "/etc/passwd",
    "/etc/shadow",
    "/proc/self/environ",
    "php://",
    "expect://",
    "data://text/html",
    "file:///etc/",
    "waitfor delay",
    "sleep(",
)

ERROR_ENTROPY_STATUSES: frozenset[int] = frozenset({400, 401, 403, 404, 405})
AUTH_BURST_STATUSES: frozenset[int] = frozenset({401, 403})

PROTECTED_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    CGNAT_NET,           # 100.64.0.0/10 (Tailscale & CGNAT)
    TAILSCALE_ULA_NET,   # fd7a:115c:a1e0::/48 (Tailscale IPv6)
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
    """Return /24 (IPv4) or /48 (IPv6) aggregation subnet key for distributed recon tracking."""
    canon = normalize_ip(ip_str)
    if not canon:
        return None
    ip = ipaddress.ip_address(canon)
    if isinstance(ip, ipaddress.IPv4Address):
        return str(ipaddress.ip_network(f"{canon}/24", strict=False))
    return str(ipaddress.ip_network(f"{canon}/48", strict=False))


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
            out.add(p.split("?", 1)[0])
    return frozenset(out)


def normalize_lure_prefix(raw: str | None) -> str:
    val = (raw or DEFAULT_LURE_PREFIX).strip()
    if not val.startswith("/"):
        val = "/" + val
    if not val.endswith("/"):
        val = val + "/"
    if val == "/":
        raise ValueError("lure_prefix must not be root '/'")
    return val


def detect_exploit_signals(method: str, raw_target: str) -> list[str]:
    """Return list of exploit / suspicious method signal names triggered by a request."""
    signals: list[str] = []
    m = (method or "GET").upper()
    if m in SUSPICIOUS_METHODS:
        signals.append(f"method:{m}")

    raw_lower = (raw_target or "").lower()
    decoded_lower = urllib.parse.unquote(raw_lower)
    double_decoded = urllib.parse.unquote(decoded_lower)
    candidates = (raw_lower, decoded_lower, double_decoded)

    for pattern in EXPLOIT_PATTERNS:
        if any(pattern in c for c in candidates):
            signals.append(f"pattern:{pattern}")

    return signals


def normalize_error_path(raw_target: str) -> str:
    """Normalize a request path for distinct-path entropy counting."""
    path = raw_target.split("?", 1)[0].strip() or "/"
    path = re.sub(r"/{2,}", "/", path)
    return path[:256]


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
    max_tarpit_slots: int = MAX_TARPIT_SLOTS
    tarpit_duration_sec: float = DEFAULT_TARPIT_DURATION_SEC
    tarpit_chunks: int = DEFAULT_TARPIT_CHUNKS
    allowlist_cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    trusted_proxy_cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    allow_unauthenticated_check: bool = False
    require_trap_token: bool = False
    # Configurable stealth deception parameters (Kerckhoffs's Principle)
    canary_prefix: str = DEFAULT_CANARY_PREFIX
    canary_secondary_prefix: str = DEFAULT_CANARY_SECONDARY_PREFIX
    lure_prefix: str = DEFAULT_LURE_PREFIX
    extra_canary_paths: frozenset[str] = frozenset()
    # Configurable multi-window & distributed behavioral thresholds
    window_sec: float = WINDOW_SEC
    slow_window_sec: float = SLOW_WINDOW_SEC
    entropy_threshold: int = ENTROPY_THRESHOLD
    slow_entropy_threshold: int = SLOW_ENTROPY_THRESHOLD
    auth_burst_threshold: int = AUTH_BURST_THRESHOLD
    exploit_ban_points: int = EXPLOIT_BAN_POINTS
    subnet_recon_threshold: int = SUBNET_RECON_THRESHOLD
    subnet_min_distinct_ips: int = SUBNET_MIN_DISTINCT_IPS
    threshold_jitter: int = 0
    audit_log_path: str | None = None

    def validate(self) -> None:
        if not self.allow_non_loopback and not is_loopback_host(self.host):
            raise ValueError(
                f"Refusing to bind non-loopback host {self.host!r} without --allow-non-loopback"
            )
        if self.port < 0 or self.port > 65535:
            raise ValueError(f"Invalid port: {self.port}")
        if self.max_tarpit_slots < 1:
            raise ValueError("max_tarpit_slots must be >= 1")
        if self.max_connections < 1:
            raise ValueError("max_connections must be >= 1")
        if not _VALID_PREFIX_RE.match(self.canary_prefix):
            raise ValueError(
                f"Invalid canary_prefix {self.canary_prefix!r} (expected e.g. 'ak_live_')"
            )
        if not _VALID_PREFIX_RE.match(self.canary_secondary_prefix):
            raise ValueError(
                f"Invalid canary_secondary_prefix {self.canary_secondary_prefix!r} (expected e.g. 'sk_live_')"
            )
        self.lure_prefix = normalize_lure_prefix(self.lure_prefix)
        if self.threshold_jitter < 0:
            raise ValueError("threshold_jitter must be >= 0")


def _load_or_create_hmac_secret(db_path: str, env_secret: str | None) -> bytes:
    if env_secret and env_secret.strip():
        return env_secret.strip().encode("utf-8")
    if db_path == ":memory:":
        return secrets.token_bytes(32)
    key_path = Path(db_path).parent / "hmac.key"
    if key_path.exists():
        data = key_path.read_bytes().strip()
        if len(data) >= 16:
            return data
    key_path.parent.mkdir(parents=True, exist_ok=True)
    secret = secrets.token_hex(32).encode("ascii")
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(secret)
    return secret


class HashChainedAuditLog:
    """Append-only SHA-256 hash-chained JSONL security audit log."""

    GENESIS_HASH = "0" * 64

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._last_hash = self._recover_last_hash()

    def _recover_last_hash(self) -> str:
        if not self.path.exists():
            return self.GENESIS_HASH
        try:
            last_line = ""
            with self.path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    if line.strip():
                        last_line = line
            if not last_line:
                return self.GENESIS_HASH
            rec = json.loads(last_line)
            h = rec.get("sha256")
            if isinstance(h, str) and len(h) == 64:
                return h
        except (OSError, ValueError):
            pass
        return self.GENESIS_HASH

    def append(self, event: dict[str, Any]) -> str:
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
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                fh.write(line)
            self._last_hash = digest
        except OSError as exc:
            LOG.warning("Failed to append audit log: %s", exc)
        return digest

    @classmethod
    def verify_file(cls, path: str | Path) -> tuple[bool, int]:
        """Verify entire hash chain of an audit log file. Returns (valid, record_count)."""
        p = Path(path)
        if not p.exists():
            return True, 0
        expected_prev = cls.GENESIS_HASH
        count = 0
        with p.open("r", encoding="utf-8") as fh:
            for raw in fh:
                line = raw.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except ValueError:
                    return False, count
                if rec.get("prev_sha256") != expected_prev:
                    return False, count
                claimed = rec.pop("sha256", None)
                canonical = json.dumps(rec, sort_keys=True, separators=(",", ":")).encode("utf-8")
                computed = hashlib.sha256(canonical).hexdigest()
                if not isinstance(claimed, str) or not hmac.compare_digest(claimed, computed):
                    return False, count
                expected_prev = claimed
                count += 1
        return True, count


class _IPWindowState:
    __slots__ = ("error_paths", "slow_error_paths", "auth_hits", "exploit_hits", "last_seen")

    def __init__(self) -> None:
        self.error_paths: collections.deque[tuple[float, str]] = collections.deque()
        self.slow_error_paths: collections.deque[tuple[float, str]] = collections.deque()
        self.auth_hits: collections.deque[float] = collections.deque()
        self.exploit_hits: collections.deque[tuple[float, int]] = collections.deque()
        self.last_seen: float = 0.0

    def prune(self, now: float, window_sec: float, slow_window_sec: float) -> None:
        cutoff = now - window_sec
        slow_cutoff = now - slow_window_sec
        while self.error_paths and self.error_paths[0][0] < cutoff:
            self.error_paths.popleft()
        while self.slow_error_paths and self.slow_error_paths[0][0] < slow_cutoff:
            self.slow_error_paths.popleft()
        while self.auth_hits and self.auth_hits[0] < cutoff:
            self.auth_hits.popleft()
        while self.exploit_hits and self.exploit_hits[0][0] < cutoff:
            self.exploit_hits.popleft()


class _SubnetWindowState:
    __slots__ = ("events", "last_seen")

    def __init__(self) -> None:
        # deque of (ts, ip, normalized_path)
        self.events: collections.deque[tuple[float, str, str]] = collections.deque()
        self.last_seen: float = 0.0

    def prune(self, now: float, window_sec: float) -> None:
        cutoff = now - window_sec
        while self.events and self.events[0][0] < cutoff:
            self.events.popleft()


class AgentWallEngine:
    """Core state engine: O(1) RAM ban cache + SQLite durability, self-verifying
    stealth HMAC honeytokens, multi-window & distributed-subnet behavioral rules.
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
        self.alerts = alerts or AlertDispatcher()
        self.audit_log = HashChainedAuditLog(config.audit_log_path) if config.audit_log_path else None

        self.canary_prefixes: tuple[str, ...] = tuple(
            dict.fromkeys((config.canary_prefix, config.canary_secondary_prefix))
        )
        escaped_prefixes = "|".join(re.escape(p) for p in self.canary_prefixes)
        self._token_candidate_re = re.compile(
            rf"(?<![A-Za-z0-9_])(?:{escaped_prefixes})[0-9a-f]{{{TOKEN_BODY_HEX_LEN}}}(?![0-9a-fA-F])"
        )
        self.canary_paths: frozenset[str] = frozenset(
            p.lower() for p in (DEFAULT_CANARY_PATHS | config.extra_canary_paths)
        )
        self.lure_prefix: str = config.lure_prefix
        self.lure_prefix_lower: str = config.lure_prefix.lower()
        self.lure_base: str = config.lure_prefix.rstrip("/")
        self.lure_base_lower: str = self.lure_base.lower()

        self._windows: collections.OrderedDict[str, _IPWindowState] = collections.OrderedDict()
        self._subnets: collections.OrderedDict[str, _SubnetWindowState] = collections.OrderedDict()
        # O(1) hot ban cache: ip -> ban_record dict
        self._active_bans: dict[str, dict[str, Any]] = {}
        self._db = self._init_db(config.db_path)
        self._reload_active_bans()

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
            "FROM bans WHERE expires_at > ?",
            (ts,),
        ).fetchall()
        self._active_bans = {
            r["ip"]: {
                "ip": r["ip"],
                "rule": r["rule"],
                "reason": r["reason"],
                "created_at": r["created_at"],
                "expires_at": r["expires_at"],
                "hits": r["hits"],
                "meta": json.loads(r["meta_json"] or "{}"),
            }
            for r in rows
        }

    def close(self) -> None:
        self._db.close()

    # -- Path classification (normalized against //, %2e, case bypasses) ----

    def _normalize_match_path(self, path: str) -> str:
        raw = path.split("?", 1)[0]
        decoded = urllib.parse.unquote(urllib.parse.unquote(raw))
        collapsed = re.sub(r"/{2,}", "/", decoded).strip()
        if len(collapsed) > 1 and collapsed.endswith("/"):
            collapsed = collapsed.rstrip("/")
        return collapsed.lower()

    def is_lure_path(self, path: str) -> bool:
        clean = self._normalize_match_path(path)
        return clean == self.lure_base_lower or clean.startswith(self.lure_prefix_lower)

    def is_canary_path(self, path: str) -> bool:
        clean = self._normalize_match_path(path)
        return clean in self.canary_paths or self.is_lure_path(clean)

    # -- Auth helper (supports zero-downtime dual-token rotation) -----------

    def verify_internal_token(self, presented: str | None) -> bool:
        """Constant-time token verification with optional zero-downtime grace token.
        Fail-closed when primary token is unset.
        """
        expected = self.config.internal_token
        if not expected or not presented:
            return False
        pres_b = presented.encode("utf-8")
        primary_ok = hmac.compare_digest(pres_b, expected.encode("utf-8"))
        prev = self.config.internal_token_previous
        prev_ok = bool(prev) and hmac.compare_digest(pres_b, prev.encode("utf-8"))
        return primary_ok or prev_ok

    # -- Stealth Self-Verifying Cryptographic Honeytokens -------------------

    def _compute_token_tag(self, prefix: str, salt: str) -> str:
        return hmac.new(
            self.hmac_secret,
            f"v2:verify:{prefix}:{salt}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:TOKEN_TAG_HEX_LEN]

    def mint_canary_token(self, ip: str, prefix: str | None = None) -> str:
        """Derive a stealth per-IP self-verifying HMAC-SHA256 honeytoken.

        Format: `<prefix><8-hex-salt><24-hex-hmac>` (looks identical to a real
        production API key; contains zero 'canary' giveaway strings).
        """
        chosen = prefix or self.config.canary_prefix
        if chosen not in self.canary_prefixes:
            raise ValueError(f"Unsupported canary prefix: {chosen!r}")
        canon = normalize_ip(ip) or "unknown"
        salt = hmac.new(
            self.hmac_secret,
            f"v2:salt:{chosen}:{canon}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:TOKEN_SALT_HEX_LEN]
        tag = self._compute_token_tag(chosen, salt)
        return f"{chosen}{salt}{tag}"

    def verify_canary_token(self, candidate: str) -> bool:
        """Return True iff candidate is a genuine HMAC-signed honeytoken minted by this engine.

        Real production keys sharing the exact same prefix fail this constant-time
        check -> 0.000% false positives.
        """
        if not candidate:
            return False
        for prefix in self.canary_prefixes:
            if candidate.startswith(prefix):
                body = candidate[len(prefix) :]
                if len(body) != TOKEN_BODY_HEX_LEN:
                    return False
                try:
                    int(body, 16)
                except ValueError:
                    return False
                salt = body[:TOKEN_SALT_HEX_LEN]
                tag = body[TOKEN_SALT_HEX_LEN:]
                expected = self._compute_token_tag(prefix, salt)
                return hmac.compare_digest(tag, expected)
        return False

    def find_verified_canary_tokens(self, *values: str | None) -> list[str]:
        """Scan untrusted strings and return ONLY cryptographically verified honeytokens."""
        found: list[str] = []
        seen: set[str] = set()
        for val in values:
            if not val:
                continue
            for cand in self._token_candidate_re.findall(val):
                if cand in seen:
                    continue
                if self.verify_canary_token(cand):
                    seen.add(cand)
                    found.append(cand)
        return found

    def _token_hash(self, token: str) -> str:
        return hmac.new(self.hmac_secret, token.encode("utf-8"), hashlib.sha256).hexdigest()

    def record_canary_issuance(
        self, ip: str, path: str, tokens: list[str], now: float | None = None
    ) -> None:
        ts = time.time() if now is None else now
        canon = normalize_ip(ip) or "unknown"
        rows = [(self._token_hash(tok), canon, path[:256], ts) for tok in tokens]
        with self._db:
            self._db.executemany(
                """
                INSERT INTO issued_canaries(token_hmac, source_ip, path, issued_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(token_hmac) DO UPDATE SET issued_at=excluded.issued_at
                """,
                rows,
            )
            self._db.execute("DELETE FROM issued_canaries WHERE issued_at < ?", (ts - 30 * 86400,))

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
        """Generate a realistic decoy response containing stealth self-verifying honeytokens."""
        p_tok = self.mint_canary_token(ip, self.config.canary_prefix)
        s_tok = self.mint_canary_token(ip, self.config.canary_secondary_prefix)
        self.record_canary_issuance(ip, path, [p_tok, s_tok])

        safe_host = re.sub(r"[^a-zA-Z0-9.:-]", "", host) or "api.internal.local"
        ref = p_tok[-8:]
        lure = self.lure_prefix
        clean = self._normalize_match_path(path)

        if clean in {"/.env", "/.env.local", "/.env.production"}:
            body = (
                "APP_ENV=production\n"
                f"SERVICE_API_KEY={p_tok}\n"
                f"BILLING_SECRET_KEY={s_tok}\n"
                f"INTERNAL_SYNC_URL=https://{safe_host}{lure}token-exchange?ref={ref}\n"
                "DATABASE_POOL_MAX=16\n"
            )
            return 200, "text/plain; charset=utf-8", body

        if clean == "/.git/head":
            return 200, "text/plain; charset=utf-8", "ref: refs/heads/main\n"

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

        if clean in {"/actuator/env", "/api/debug/config"}:
            doc = {
                "status": "UP",
                "activeProfiles": ["prod"],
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
            body = json.dumps(
                {
                    "format": "summary",
                    "token_ref": p_tok,
                    "download": f"{lure}heapdump?ref={ref}",
                }
            )
            return 200, "application/json", body

        if clean in {"/wp-login.php", "/xmlrpc.php", "/phpinfo.php", "/server-status"}:
            body = (
                "<!doctype html><html><head><title>Status</title></head><body>"
                f"<!-- diag-token:{p_tok} -->"
                f'<a href="{lure}diagnostics?ref={ref}">Diagnostics</a>'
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

    # -- O(1) RAM Hot Ban Store + SQLite Durability -------------------------

    def is_banned(self, ip: str, now: float | None = None) -> dict[str, Any] | None:
        """O(1) in-RAM ban check (zero SQLite I/O on hot path)."""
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

    def ban_ip(
        self,
        *,
        ip: str,
        rule: str,
        reason: str,
        duration_sec: int,
        severity: str = "HIGH",
        meta: dict[str, Any] | None = None,
        now: float | None = None,
        dispatch_alert: bool = True,
    ) -> dict[str, Any]:
        """Ban an IP unless protected. Updates RAM cache + SQLite + audit log + alerts."""
        canon = normalize_ip(ip)
        if not canon or is_protected_ip(canon, self.config.allowlist_cidrs):
            return {
                "banned": False,
                "protected": True,
                "ip": canon or ip,
                "rule": rule,
                "reason": "protected_ip",
                "expires_at": None,
            }

        ts = time.time() if now is None else now
        expires_at = ts + duration_sec
        meta_payload = meta or {}

        existing = self._active_bans.get(canon)
        hits = 1
        created_at = ts
        if existing and existing["expires_at"] > ts:
            expires_at = max(existing["expires_at"], expires_at)
            hits = int(existing.get("hits", 1)) + 1
            created_at = float(existing.get("created_at", ts))

        rec = {
            "ip": canon,
            "rule": rule,
            "reason": reason,
            "created_at": created_at,
            "expires_at": expires_at,
            "hits": hits,
            "meta": meta_payload,
        }
        if canon not in self._active_bans and len(self._active_bans) >= MAX_ACTIVE_BANS:
            # Evict earliest-expiring entry so botnet floods cannot OOM memory-capped daemons
            oldest_ip = min(self._active_bans, key=lambda k: self._active_bans[k]["expires_at"])
            self._active_bans.pop(oldest_ip, None)
        self._active_bans[canon] = rec

        with self._db:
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
                (canon, rule, reason, ts, expires_at, json.dumps(meta_payload)),
            )

        if self.audit_log is not None:
            self.audit_log.append(
                {
                    "event": "ban",
                    "ip": canon,
                    "rule": rule,
                    "severity": severity,
                    "duration_sec": duration_sec,
                    "meta": meta_payload,
                }
            )

        result = {
            "banned": True,
            "protected": False,
            "ip": canon,
            "rule": rule,
            "reason": reason,
            "expires_at": expires_at,
        }

        if dispatch_alert:
            self._fire_alert(
                rule=rule,
                ip=canon,
                severity=severity,
                title=f"AgentWall BAN [{rule}] {canon}",
                message=f"Banned {canon} for {duration_sec // 3600}h ({reason})",
                details=meta_payload,
                push_cloudflare=True,
            )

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
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            self.alerts.dispatch(
                rule=rule,
                ip=ip,
                severity=severity,
                title=title,
                message=message,
                details=details,
                push_cloudflare=push_cloudflare,
            )
            return

        loop.run_in_executor(
            None,
            lambda: self.alerts.dispatch(
                rule=rule,
                ip=ip,
                severity=severity,
                title=title,
                message=message,
                details=details,
                push_cloudflare=push_cloudflare,
            ),
        )

    # -- Behavioral, Slow-and-Low, Distributed Subnet & Honeytoken Rules ----

    def _effective_threshold(self, ip: str, rule_name: str, base: int, now: float) -> int:
        jitter = self.config.threshold_jitter
        if jitter <= 0:
            return base
        hour_bucket = int(now // 3600)
        digest = hmac.new(
            self.hmac_secret,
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

    def evaluate_request(
        self,
        *,
        ip: str,
        method: str = "GET",
        path: str = "/",
        status: int | None = None,
        headers: dict[str, str] | None = None,
        canary_token_hint: str | None = None,
        now: float | None = None,
    ) -> dict[str, Any]:
        """Evaluate an inbound request or telemetry event against all defense layers."""
        ts = time.time() if now is None else now
        canon = normalize_ip(ip)
        if not canon:
            return {"banned": False, "protected": True, "rule": None, "expires_at": None}

        existing = self.is_banned(canon, now=ts)
        if existing:
            return {
                "banned": True,
                "protected": False,
                "rule": existing["rule"],
                "reason": existing["reason"],
                "expires_at": existing["expires_at"],
            }

        hdrs = {k.lower(): str(v) for k, v in (headers or {}).items()}
        tokens = self.find_verified_canary_tokens(
            path,
            canary_token_hint,
            hdrs.get("authorization"),
            hdrs.get("proxy-authorization"),
            hdrs.get("x-api-key"),
            hdrs.get("x-auth-token"),
            hdrs.get("cookie"),
            hdrs.get("referer"),
            hdrs.get("x-forwarded-uri"),
            hdrs.get("x-original-uri"),
        )

        # 1. Zero-FP Cryptographically Verified Stealth Honeytoken Reuse -> Instant 7d ban + URGENT
        if tokens:
            token = tokens[0]
            issuer = self.lookup_canary_issuer(token)
            meta: dict[str, Any] = {
                "token_fingerprint": hashlib.sha256(token.encode("utf-8")).hexdigest()[:12],
                "path": normalize_error_path(path),
                "verified_issuer": issuer is not None,
            }
            if issuer:
                meta["origin_ip"] = issuer["source_ip"]
                meta["origin_path"] = issuer["path"]
            res = self.ban_ip(
                ip=canon,
                rule="honeytoken_reuse",
                reason="HMAC-verified honeytoken presented on live endpoint",
                duration_sec=BAN_DURATION_CANARY_SEC,
                severity="URGENT",
                meta=meta,
                now=ts,
            )
            # Proxy-rotation attribution: also ban original harvesting IP
            if issuer and issuer["source_ip"] != canon:
                self.ban_ip(
                    ip=issuer["source_ip"],
                    rule="honeytoken_origin",
                    reason=f"Honeytoken harvested by this IP was reused by {canon}",
                    duration_sec=BAN_DURATION_CANARY_SEC,
                    severity="URGENT",
                    meta={"reused_by": canon, "origin_path": issuer["path"]},
                    now=ts,
                )
            return res

        # 2. Zero-FP Synthetic Lure URL Follow -> Instant 7d ban + URGENT
        if self.is_lure_path(path):
            return self.ban_ip(
                ip=canon,
                rule="canary_lure_followed",
                reason=f"Followed synthetic lure URL {normalize_error_path(path)}",
                duration_sec=BAN_DURATION_CANARY_SEC,
                severity="URGENT",
                meta={"path": normalize_error_path(path)},
                now=ts,
            )

        # Protected IPs are never scored/banned
        if is_protected_ip(canon, self.config.allowlist_cidrs):
            return {"banned": False, "protected": True, "rule": None, "expires_at": None}

        state = self._get_window(canon, ts)

        # 3. Exploit Payload & Suspicious Method Scoring (2 hits = 10 pts -> 24h)
        signals = detect_exploit_signals(method, path)
        if signals:
            state.exploit_hits.append((ts, EXPLOIT_HIT_POINTS))
            total_pts = sum(pts for _, pts in state.exploit_hits)
            if total_pts >= self.config.exploit_ban_points:
                return self.ban_ip(
                    ip=canon,
                    rule="behavioral_exploit_score",
                    reason=f"Exploit/suspicious request score reached {total_pts} pts ({','.join(signals[:3])})",
                    duration_sec=BAN_DURATION_EXPLOIT_SEC,
                    severity="HIGH",
                    meta={"points": total_pts, "signals": signals[:5]},
                    now=ts,
                )

        # 4. Auth Bruteforce Burst (>= 25 401/403 in 60s -> 6h)
        if status in AUTH_BURST_STATUSES:
            state.auth_hits.append(ts)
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
                    meta={"auth_failures_window": len(state.auth_hits)},
                    now=ts,
                )

        # 5. Fast (60s) + Slow-and-Low (600s) Distinct Error Path Entropy + Distributed /24 Subnet Recon
        if status in ERROR_ENTROPY_STATUSES:
            norm_path = normalize_error_path(path)
            state.error_paths.append((ts, norm_path))
            state.slow_error_paths.append((ts, norm_path))

            distinct_fast = {p for _, p in state.error_paths}
            fast_limit = self._effective_threshold(
                canon, "entropy", self.config.entropy_threshold, ts
            )
            if len(distinct_fast) >= fast_limit:
                return self.ban_ip(
                    ip=canon,
                    rule="behavioral_error_entropy",
                    reason=f"{len(distinct_fast)} distinct error paths in {int(self.config.window_sec)}s",
                    duration_sec=BAN_DURATION_ENTROPY_SEC,
                    severity="HIGH",
                    meta={"distinct_error_paths_fast": len(distinct_fast)},
                    now=ts,
                )

            distinct_slow = {p for _, p in state.slow_error_paths}
            slow_limit = self._effective_threshold(
                canon, "slow_entropy", self.config.slow_entropy_threshold, ts
            )
            if len(distinct_slow) >= slow_limit:
                return self.ban_ip(
                    ip=canon,
                    rule="behavioral_slow_recon",
                    reason=f"{len(distinct_slow)} distinct error paths in {int(self.config.slow_window_sec)}s (slow-and-low recon)",
                    duration_sec=BAN_DURATION_ENTROPY_SEC,
                    severity="HIGH",
                    meta={"distinct_error_paths_slow": len(distinct_slow)},
                    now=ts,
                )

            # Distributed /24 (IPv4) or /48 (IPv6) proxy-pool recon detection
            subnet = subnet_key_for_ip(canon)
            if subnet:
                sub_state = self._get_subnet_window(subnet, ts)
                sub_state.events.append((ts, canon, norm_path))
                sub_ips = {e_ip for _, e_ip, _ in sub_state.events}
                sub_paths = {e_path for _, _, e_path in sub_state.events}
                if (
                    len(sub_ips) >= self.config.subnet_min_distinct_ips
                    and len(sub_paths) >= self.config.subnet_recon_threshold
                ):
                    res = self.ban_ip(
                        ip=canon,
                        rule="behavioral_subnet_recon",
                        reason=(
                            f"Distributed recon from {subnet}: {len(sub_paths)} distinct paths "
                            f"across {len(sub_ips)} IPs in {int(self.config.window_sec)}s"
                        ),
                        duration_sec=BAN_DURATION_SUBNET_SEC,
                        severity="HIGH",
                        meta={
                            "subnet": subnet,
                            "distinct_ips": len(sub_ips),
                            "distinct_paths": len(sub_paths),
                        },
                        now=ts,
                    )
                    # Also ban sibling IPs participating in the same distributed scan
                    for peer_ip in sub_ips:
                        if peer_ip != canon:
                            self.ban_ip(
                                ip=peer_ip,
                                rule="behavioral_subnet_recon",
                                reason=f"Participated in distributed recon from {subnet}",
                                duration_sec=BAN_DURATION_SUBNET_SEC,
                                severity="HIGH",
                                meta={"subnet": subnet, "trigger_ip": canon},
                                now=ts,
                                dispatch_alert=False,
                            )
                    return res

        return {"banned": False, "protected": False, "rule": None, "expires_at": None}


class AgentWallServer:
    """Hardened asyncio HTTP/1.1 loopback server with anti-smuggling parser,
    connection concurrency cap, stealth responses, and bounded passive tarpit.
    """

    def __init__(self, engine: AgentWallEngine) -> None:
        self.engine = engine
        self.config = engine.config
        self._conn_sem = asyncio.Semaphore(self.config.max_connections)
        self._tarpit_sem = asyncio.Semaphore(self.config.max_tarpit_slots)
        self._tarpit_active = 0
        self._server: asyncio.AbstractServer | None = None
        self.bound_port: int = self.config.port

    @property
    def tarpit_active(self) -> int:
        return self._tarpit_active

    async def start(self) -> None:
        self.config.validate()
        self._server = await asyncio.start_server(
            self._handle_client_guarded,
            host=self.config.host,
            port=self.config.port,
            reuse_address=True,
            backlog=128,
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

    async def _handle_client_guarded(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        if self._conn_sem.locked():
            try:
                writer.close()
                await writer.wait_closed()
            except OSError:
                pass
            return
        async with self._conn_sem:
            await self._handle_client(reader, writer)

    async def _read_http_request(
        self, reader: asyncio.StreamReader
    ) -> tuple[str, str, dict[str, str], bytes] | None:
        try:
            header_blob = await asyncio.wait_for(
                reader.readuntil(b"\r\n\r\n"), timeout=READ_TIMEOUT_SEC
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
        content_length_seen = False
        for line in lines[1:]:
            if ":" not in line:
                return None
            k_raw, v_raw = line.split(":", 1)
            k = k_raw.strip().lower()
            v = v_raw.strip()
            if not k or any(ord(c) < 32 and c != "\t" for c in v):
                return None
            # Anti-smuggling: reject Transfer-Encoding & duplicate Content-Length
            if k == "transfer-encoding":
                return None
            if k == "content-length":
                if content_length_seen:
                    return None
                content_length_seen = True
            headers[k] = v

        content_len = 0
        if "content-length" in headers:
            cl_raw = headers["content-length"]
            if not cl_raw.isdigit():
                return None
            content_len = int(cl_raw)
            if content_len < 0 or content_len > MAX_BODY_BYTES:
                return None

        body = b""
        if content_len > 0:
            try:
                body = await asyncio.wait_for(
                    reader.readexactly(content_len), timeout=READ_TIMEOUT_SEC
                )
            except (asyncio.TimeoutError, asyncio.IncompleteReadError, OSError):
                return None

        return method, target, headers, body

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

        # Only honor forwarded client-IP headers when peer is loopback or an explicit trusted proxy
        if self._is_trusted_proxy_peer(peer_ip):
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

    async def _send_response(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        reason: str,
        body: bytes | str,
        content_type: str = "application/json",
        extra_headers: dict[str, str] | None = None,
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
        raw = ("\r\n".join(hdr_lines) + "\r\n\r\n").encode("ascii") + raw_body
        writer.write(raw)
        await writer.drain()

    def _select_puzzle_mode(self, target: str, seed_hex: str) -> str:
        """Select one of three mathematically unsolvable passive LLM-sink modes."""
        low = target.lower()
        if any(k in low for k in ("verify", "token-exchange", "auth", "rotate", "login", "stage")):
            return "auth_stage"
        if any(k in low for k in ("export", "restore", "heapdump", "backup", "pow", "dump")):
            return "unsolvable_pow"
        if any(k in low for k in ("tarpit", "openapi", "metrics", "diagnostics", "node", "archive", "users")):
            return "openapi_labyrinth"
        return ("openapi_labyrinth", "auth_stage", "unsolvable_pow")[int(seed_hex[:2], 16) % 3]

    async def _serve_passive_tarpit(
        self, writer: asyncio.StreamWriter, ip: str, target: str
    ) -> None:
        """Self-DoS-proof bounded passive LLM tarpit with 3 mathematically unsolvable
        puzzle modes (100% passive, zero hack-back, zero leaky headers):
          1. auth_stage: realistic 'stage 2/3' HMAC challenge referencing a nonexistent salt
          2. unsolvable_pow: 64-bit leading-zero SHA-256 PoW gate (infeasible for attacker CPU)
          3. openapi_labyrinth: infinite deterministic paginated OpenAPI/vault shard stream
        """
        if self._tarpit_sem.locked():
            await self._send_response(
                writer,
                429,
                "Too Many Requests",
                json.dumps({"error": "rate_limited", "retry_after": 60}),
                extra_headers={
                    "Retry-After": "60",
                    "X-Robots-Tag": "noindex, nofollow",
                },
            )
            return

        await self._tarpit_sem.acquire()
        self._tarpit_active += 1
        try:
            chunks = max(1, self.config.tarpit_chunks)
            interval = max(0.0, self.config.tarpit_duration_sec / chunks)
            seed = hashlib.sha256(f"{ip}:{target}".encode("utf-8")).hexdigest()
            seed_short = seed[:12]
            lure = self.engine.lure_prefix
            mode = self._select_puzzle_mode(target, seed)

            async def write_chunk(text: str) -> None:
                data = text.encode("utf-8")
                writer.write(f"{len(data):x}\r\n".encode("ascii") + data + b"\r\n")
                await writer.drain()

            if mode == "auth_stage":
                # Bounded slow drip before returning a realistic "almost there (stage 2/3)"
                # cryptographic auth challenge whose server salt does not exist.
                status_line = "HTTP/1.1 401 Unauthorized\r\n"
                headers = (
                    status_line
                    + "Content-Type: application/json; charset=utf-8\r\n"
                    + "Transfer-Encoding: chunked\r\n"
                    + "Cache-Control: no-store\r\n"
                    + "X-Content-Type-Options: nosniff\r\n"
                    + "X-Robots-Tag: noindex, nofollow\r\n"
                    + "Connection: close\r\n\r\n"
                ).encode("ascii")
                writer.write(headers)
                await writer.drain()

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
                await writer.drain()
                return

            if mode == "unsolvable_pow":
                # 64-bit leading-zero SHA-256 Proof-of-Work gate (2^64 expected hashes = infeasible)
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
                await writer.drain()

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
                await writer.drain()
                return

            # Default mode: openapi_labyrinth (infinite deterministic paginated schema + vault shards)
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
            await writer.drain()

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
            await write_chunk(
                f'],"pagination":{{"has_more":true,"next_cursor":"{next_cursor}",'
                f'"next_url":"{lure}node/page?cursor={next_cursor}",'
                f'"export_url":"{lure}export?ticket={next_cursor}"}}}}'
            )
            writer.write(b"0\r\n\r\n")
            await writer.drain()
        except (ConnectionResetError, BrokenPipeError, OSError, asyncio.CancelledError):
            pass
        finally:
            self._tarpit_active -= 1
            self._tarpit_sem.release()

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            req = await self._read_http_request(reader)
            if req is None:
                return
            method, target, headers, body = req
            path = target.split("?", 1)[0]

            # 1. Loopback health endpoint
            if method == "GET" and path == "/health":
                bans = self.engine.list_active_bans()
                await self._send_response(
                    writer,
                    200,
                    "OK",
                    json.dumps(
                        {
                            "status": "ok",
                            "version": __version__,
                            "active_bans": len(bans),
                            "tarpit_active": self._tarpit_active,
                            "tarpit_max": self.config.max_tarpit_slots,
                        }
                    ),
                )
                return

            # 2. Internal control plane endpoints (always fail-closed token auth)
            if path == "/internal/bans":
                if not self.engine.verify_internal_token(self._extract_internal_token(headers)):
                    await self._send_response(writer, 401, "Unauthorized", '{"error":"unauthorized"}')
                    return
                if method != "GET":
                    await self._send_response(writer, 405, "Method Not Allowed", '{"error":"method_not_allowed"}')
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
                    res = self.engine.evaluate_request(
                        ip=str(ev.get("ip", "")),
                        method=str(ev.get("method", "GET")),
                        path=str(ev.get("path", "/")),
                        status=ev.get("status") if isinstance(ev.get("status"), int) else None,
                        headers=ev.get("headers") if isinstance(ev.get("headers"), dict) else None,
                        canary_token_hint=ev.get("canary_token") if isinstance(ev.get("canary_token"), str) else None,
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
                )
                if res.get("banned"):
                    # 100% stealthy 403: never leak rule names or AgentWall headers to external clients
                    await self._send_response(
                        writer,
                        403,
                        "Forbidden",
                        '{"error":"forbidden"}',
                    )
                else:
                    await self._send_response(
                        writer,
                        200,
                        "OK",
                        '{"ok":true}',
                    )
                return

            # 3. Trap endpoints: ALL /trap/* (or direct canary/lure path)
            if path.startswith("/trap/") or path == "/trap" or self.engine.is_canary_path(path):
                if self.config.require_trap_token:
                    if not self.engine.verify_internal_token(self._extract_internal_token(headers)):
                        await self._send_response(writer, 401, "Unauthorized", '{"error":"unauthorized"}')
                        return

                client_ip = self._extract_client_ip(headers, writer)
                sub_target = target[5:] if target.startswith("/trap/") else (
                    "/" if target == "/trap" else target
                )
                sub_path = sub_target.split("?", 1)[0]

                if sub_path.startswith("/tarpit"):
                    await self._serve_passive_tarpit(writer, client_ip, sub_target)
                    return

                if self.engine.is_lure_path(sub_path):
                    self.engine.evaluate_request(
                        ip=client_ip, method=method, path=sub_target, headers=headers
                    )
                    await self._serve_passive_tarpit(writer, client_ip, sub_target)
                    return

                if self.engine.is_canary_path(sub_path):
                    host_hdr = headers.get("x-forwarded-host") or headers.get("host") or "api.internal.local"
                    status_code, ctype, decoy_body = self.engine.render_canary_decoy(
                        client_ip, sub_path, host=host_hdr
                    )
                    await self._send_response(
                        writer,
                        status_code,
                        "OK" if status_code == 200 else "Not Found",
                        decoy_body,
                        content_type=ctype,
                        extra_headers={"X-Robots-Tag": "noindex, nofollow"},
                    )
                    return

                await self._serve_passive_tarpit(writer, client_ip, sub_target)
                return

            await self._send_response(writer, 404, "Not Found", '{"error":"not_found"}')
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except OSError:
                pass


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

    internal_token = os.environ.get("AGENTWALL_INTERNAL_TOKEN", "").strip()
    internal_token_previous = os.environ.get("AGENTWALL_INTERNAL_TOKEN_PREVIOUS", "").strip()
    if not internal_token:
        LOG.warning(
            "AGENTWALL_INTERNAL_TOKEN is unset; /internal/* endpoints will fail closed (401)."
        )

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
        allow_unauthenticated_check=os.environ.get("AGENTWALL_CHECK_ALLOW_UNAUTH", "0") == "1",
        require_trap_token=os.environ.get("AGENTWALL_TRAP_REQUIRE_TOKEN", "0") == "1",
        canary_prefix=os.environ.get("AGENTWALL_CANARY_PREFIX", DEFAULT_CANARY_PREFIX).strip(),
        canary_secondary_prefix=os.environ.get(
            "AGENTWALL_CANARY_SECONDARY_PREFIX", DEFAULT_CANARY_SECONDARY_PREFIX
        ).strip(),
        lure_prefix=os.environ.get("AGENTWALL_LURE_PREFIX", DEFAULT_LURE_PREFIX).strip(),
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
        subnet_recon_threshold=int(
            os.environ.get("AGENTWALL_SUBNET_RECON_THRESHOLD", str(SUBNET_RECON_THRESHOLD))
        ),
        subnet_min_distinct_ips=int(
            os.environ.get("AGENTWALL_SUBNET_MIN_DISTINCT_IPS", str(SUBNET_MIN_DISTINCT_IPS))
        ),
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
