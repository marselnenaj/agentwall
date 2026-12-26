"""AgentWall Host Runtime Sentinel.

Zero external dependencies (Python 3.10+ stdlib only).
Pure parsing functions are testable without elevated privileges:
- parse_public_listeners(ss_output): flags unexpected public TCP LISTEN / UDP sockets
  outside loopback (127.0.0.0/8, ::1), Tailscale (100.64.0.0/10, fd7a:115c:a1e0::/48,
  %tailscale0, UDP 41641), and allowed web ports (80, 443).
- parse_suspicious_egress(ss_output, watched_procs, allowed_ports): flags unexpected
  non-443/80/53 outbound TCP connections from web/DB/shell processes to public IPs.
- Defense health check (agentwall.service active) + cooldown-deduplicated alert delivery
  with safe root/sentinel-isolated state directory (/var/lib/agentwall-sentinel).
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import os
import re
import shutil
import subprocess
import sys
from typing import Any

from .alerts import AlertDispatcher, CGNAT_NET, TAILSCALE_ULA_NET, _SAFE_EXEC_ENV

LOG = logging.getLogger("agentwall.sentinel")

DEFAULT_ALLOWED_LISTEN_PORTS: frozenset[int] = frozenset({80, 443})
DEFAULT_ALLOWED_UDP_PORTS: frozenset[int] = frozenset({41641})  # Tailscale WireGuard UDP
DEFAULT_ALLOWED_EGRESS_PORTS: frozenset[int] = frozenset({53, 80, 443})
DEFAULT_ALLOWED_LOCAL_INBOUND_PORTS: frozenset[int] = frozenset({80, 443, 3000, 8000, 8080})
DEFAULT_WATCHED_PROC_PREFIXES: tuple[str, ...] = (
    "node",
    "python",
    "postgres",
    "mysql",
    "mariadbd",
    "mongod",
    "redis",
    "valkey",
    "caddy",
    "nginx",
    "traefik",
    "php-fpm",
    "php",
    "ruby",
    "java",
    "gunicorn",
    "uvicorn",
    "bun",
    "deno",
    "bash",
    "dash",
    "sh",
    "nc",
    "ncat",
    "socat",
    "curl",
    "wget",
    "chisel",
    "frpc",
    "frps",
    "gost",
    "ligolo",
    "artex",
    "mitmproxy",
    "nuclei",
    "sqlmap",
)

PROC_RE = re.compile(r'\("([^"]+)"\s*,\s*pid=(\d+)')
PROC_NAME_ONLY_RE = re.compile(r'\("([^"]+)"')

_RFC1918_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def _split_addr_port(endpoint: str) -> tuple[str, int | None, str | None]:
    tok = endpoint.strip()
    if not tok:
        return "", None, None

    iface: str | None = None
    if tok.startswith("["):
        close = tok.find("]")
        if close == -1:
            return tok, None, None
        host_part = tok[1:close]
        rest = tok[close + 1 :]
        port: int | None = None
        if rest.startswith("%"):
            # Linux ss emits "[fe80::1]%enp6s0:546" or "[::]%tailscale0:22"
            if ":" in rest:
                iface_part, p_str = rest[1:].rsplit(":", 1)
                iface = iface_part or None
                port = int(p_str) if p_str.isdigit() else None
            else:
                iface = rest[1:] or None
        elif rest.startswith(":"):
            p_str = rest[1:]
            port = int(p_str) if p_str.isdigit() else None
        if "%" in host_part:
            host_part, inner_iface = host_part.split("%", 1)
            if not iface:
                iface = inner_iface
        return host_part, port, iface

    if ":" not in tok:
        return tok, None, None
    host_part, p_str = tok.rsplit(":", 1)
    port = int(p_str) if p_str.isdigit() else None
    if "%" in host_part:
        host_part, iface = host_part.split("%", 1)
    return host_part, port, iface


def _is_loopback_or_tailscale(host: str, iface: str | None) -> bool:
    if iface:
        if iface == "lo" or iface.startswith("tailscale"):
            return True

    h = host.strip().lower()
    if not h or h in {"*", "0.0.0.0", "::"}:
        return False

    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False

    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    if ip.is_loopback or ip.is_link_local or ip.is_multicast:
        return True
    if isinstance(ip, ipaddress.IPv4Address) and ip in CGNAT_NET:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip in TAILSCALE_ULA_NET:
        return True
    return False


def _is_rfc1918_ip(host: str) -> bool:
    try:
        ip = ipaddress.ip_address(host.strip())
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return isinstance(ip, ipaddress.IPv4Address) and any(ip in net for net in _RFC1918_NETS)


def _extract_processes(line: str) -> list[tuple[str, int | None]]:
    found: list[tuple[str, int | None]] = []
    for name, pid_str in PROC_RE.findall(line):
        found.append((name, int(pid_str)))
    if not found:
        for name in PROC_NAME_ONLY_RE.findall(line):
            found.append((name, None))
    return found


def _matches_watched_proc(proc_name: str, watched: set[str] | frozenset[str] | tuple[str, ...]) -> bool:
    low = proc_name.lower()
    for w in watched:
        if low == w or (len(w) >= 3 and low.startswith(w)):
            return True
    return False


def parse_public_listeners(
    ss_output: str,
    allowed_ports: set[int] | frozenset[int] | None = None,
    allowed_udp_ports: set[int] | frozenset[int] | None = None,
) -> list[dict[str, Any]]:
    """Flag unexpected TCP LISTEN or UDP sockets outside loopback & Tailscale."""
    allowed_tcp = DEFAULT_ALLOWED_LISTEN_PORTS if allowed_ports is None else allowed_ports
    allowed_udp = DEFAULT_ALLOWED_UDP_PORTS if allowed_udp_ports is None else allowed_udp_ports
    findings: list[dict[str, Any]] = []

    for raw_line in ss_output.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("Netid") or line.startswith("State"):
            continue

        parts = line.split()
        if len(parts) < 5:
            continue

        if parts[0].lower() in {"tcp", "udp", "tcp6", "udp6"}:
            proto = parts[0].lower()
            state = parts[1].upper()
            local_ep = parts[4]
        else:
            proto = "tcp"
            state = parts[0].upper()
            local_ep = parts[3]

        if proto.startswith("tcp") and state != "LISTEN":
            continue
        if proto.startswith("udp") and state not in {"UNCONN", "LISTEN"}:
            continue

        host, port, iface = _split_addr_port(local_ep)
        if _is_loopback_or_tailscale(host, iface):
            continue

        if proto.startswith("tcp") and port is not None and port in allowed_tcp:
            continue
        if proto.startswith("udp") and port is not None and port in allowed_udp:
            continue

        procs = _extract_processes(line)
        proc_str = ",".join(name for name, _ in procs) if procs else "unknown"
        findings.append(
            {
                "proto": proto,
                "state": state,
                "local_addr": local_ep,
                "bind_ip": host,
                "port": port,
                "process": proc_str,
                "reason": f"Unexpected public {proto.upper()} socket on {local_ep}",
            }
        )

    return findings


def parse_suspicious_egress(
    ss_output: str,
    watched_procs: set[str] | frozenset[str] | tuple[str, ...] | None = None,
    allowed_ports: set[int] | frozenset[int] | None = None,
    allowed_local_ports: set[int] | frozenset[int] | None = None,
    allow_rfc1918_egress: bool = True,
) -> list[dict[str, Any]]:
    """Flag unexpected outbound TCP connections from watched web/DB/shell processes."""
    watched = tuple(p.lower() for p in (DEFAULT_WATCHED_PROC_PREFIXES if watched_procs is None else watched_procs))
    allowed = DEFAULT_ALLOWED_EGRESS_PORTS if allowed_ports is None else allowed_ports
    local_inbound = DEFAULT_ALLOWED_LOCAL_INBOUND_PORTS if allowed_local_ports is None else allowed_local_ports
    findings: list[dict[str, Any]] = []

    for raw_line in ss_output.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("State") or line.startswith("Netid"):
            continue

        parts = line.split()
        if len(parts) < 5:
            continue

        if parts[0].lower() in {"tcp", "tcp6"}:
            if len(parts) < 6:
                continue
            state = parts[1].upper()
            if state != "ESTAB":
                continue
            local_ep, peer_ep = parts[4], parts[5]
        elif parts[0].upper() in {"ESTAB", "SYN-SENT", "SYN-RECV", "LISTEN", "TIME-WAIT", "CLOSE-WAIT"}:
            state = parts[0].upper()
            if state != "ESTAB":
                continue
            local_ep, peer_ep = parts[3], parts[4]
        else:
            local_ep, peer_ep = parts[2], parts[3]

        procs = _extract_processes(line)
        if not procs:
            continue

        matched_procs = [(n, pid) for n, pid in procs if _matches_watched_proc(n, watched)]
        if not matched_procs:
            continue

        peer_host, peer_port, peer_iface = _split_addr_port(peer_ep)
        if _is_loopback_or_tailscale(peer_host, peer_iface):
            continue
        if allow_rfc1918_egress and _is_rfc1918_ip(peer_host):
            continue

        if peer_port is not None and peer_port in allowed:
            continue

        _, local_port, _ = _split_addr_port(local_ep)
        if local_port is not None and local_port in local_inbound:
            continue

        proc_name, proc_pid = matched_procs[0]
        findings.append(
            {
                "local_addr": local_ep,
                "peer_addr": peer_ep,
                "peer_ip": peer_host,
                "peer_port": peer_port,
                "process": proc_name,
                "pid": proc_pid,
                "reason": f"Suspicious outbound connection from {proc_name} to {peer_ep}",
            }
        )

    return findings


def _resolve_sys_bin(name: str) -> str:
    for prefix in ("/usr/sbin", "/usr/bin", "/sbin", "/bin"):
        cand = os.path.join(prefix, name)
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    found = shutil.which(name, path=_SAFE_EXEC_ENV["PATH"])
    return found or name


def _run_cmd(argv: list[str], timeout: float = 5.0) -> tuple[int, str]:
    try:
        resolved = [_resolve_sys_bin(argv[0]), *argv[1:]]
        proc = subprocess.run(
            resolved,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
            env=_SAFE_EXEC_ENV,
            check=False,
        )
        return proc.returncode, proc.stdout
    except (OSError, subprocess.TimeoutExpired):
        return 127, ""


def check_defense_health(service_name: str = "agentwall.service") -> dict[str, Any]:
    """Check whether agentwall.service is active under systemd."""
    rc, out = _run_cmd(["systemctl", "is-active", service_name], timeout=5.0)
    status = out.strip() or ("inactive" if rc != 0 else "active")
    return {"service": service_name, "active": rc == 0 and status == "active", "status": status}


def _parse_int_set(raw: str | None, default: frozenset[int]) -> set[int]:
    if not raw or not raw.strip():
        return set(default)
    out: set[int] = set()
    for part in raw.split(","):
        p = part.strip()
        if p.isdigit():
            out.add(int(p))
    return out


def _parse_str_tuple(raw: str | None, default: tuple[str, ...]) -> tuple[str, ...]:
    if not raw or not raw.strip():
        return default
    return tuple(p.strip().lower() for p in raw.split(",") if p.strip())


def _drop_ambient_capabilities() -> dict[str, bool]:
    """Drop Linux ambient, effective, permitted, and inheritable capabilities before alerting.

    Prevents retained CAP_DAC_READ_SEARCH / CAP_SYS_PTRACE from remaining active during
    outbound TLS/HTTP alert delivery or helper execution.
    """
    status = {"ambient_cleared": False, "capset_dropped": False}
    if sys.platform != "linux":
        return status
    try:
        import ctypes
        import platform

        libc = ctypes.CDLL(None, use_errno=True)
        # 1. Clear ambient capabilities: PR_CAP_AMBIENT = 47, PR_CAP_AMBIENT_CLEAR_ALL = 4
        if libc.prctl(47, 4, 0, 0, 0) == 0:
            status["ambient_cleared"] = True

        # 2. Drop CapEff / CapPrm / CapInh permanently via Linux capset(2) v3 ABI
        class _CapUserHeader(ctypes.Structure):
            _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int32)]

        class _CapUserData(ctypes.Structure):
            _fields_ = [
                ("effective", ctypes.c_uint32),
                ("permitted", ctypes.c_uint32),
                ("inheritable", ctypes.c_uint32),
            ]

        sys_capset_map = {
            "x86_64": 126,
            "aarch64": 91,
            "riscv64": 91,
            "armv7l": 185,
        }
        sys_nr = sys_capset_map.get(platform.machine().lower())
        if sys_nr is not None:
            hdr = _CapUserHeader(version=0x20080522, pid=0)
            data = (_CapUserData * 2)()
            if libc.syscall(sys_nr, ctypes.byref(hdr), ctypes.byref(data)) == 0:
                status["capset_dropped"] = True
    except Exception:
        pass
    return status


def _extract_live_tcp_listen_ports(ss_listen_output: str) -> set[int]:
    """Parse active local TCP LISTEN ports from `ss -tulnpH` output."""
    ports: set[int] = set()
    for raw_line in ss_listen_output.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("Netid") or line.startswith("State"):
            continue
        parts = line.split()
        if len(parts) < 5:
            continue
        if parts[0].lower() in {"tcp", "tcp6"} and parts[1].upper() == "LISTEN":
            _, port, _ = _split_addr_port(parts[4])
            if port is not None:
                ports.add(port)
        elif parts[0].upper() == "LISTEN":
            _, port, _ = _split_addr_port(parts[3])
            if port is not None:
                ports.add(port)
    return ports


def run_sentinel(
    *,
    alerts: AlertDispatcher | None = None,
    check_service: bool = True,
    service_name: str = "agentwall.service",
    emit_json: bool = False,
) -> int:
    allowed_listen = _parse_int_set(
        os.environ.get("AGENTWALL_SENTINEL_ALLOWED_LISTEN_PORTS"),
        DEFAULT_ALLOWED_LISTEN_PORTS,
    )
    allowed_udp = _parse_int_set(
        os.environ.get("AGENTWALL_SENTINEL_ALLOWED_UDP_PORTS"),
        DEFAULT_ALLOWED_UDP_PORTS,
    )
    allowed_egress = _parse_int_set(
        os.environ.get("AGENTWALL_SENTINEL_ALLOWED_EGRESS_PORTS"),
        DEFAULT_ALLOWED_EGRESS_PORTS,
    )
    allowed_local_in = _parse_int_set(
        os.environ.get("AGENTWALL_SENTINEL_ALLOWED_LOCAL_PORTS"),
        DEFAULT_ALLOWED_LOCAL_INBOUND_PORTS,
    )
    allow_rfc1918 = os.environ.get("AGENTWALL_SENTINEL_ALLOW_RFC1918_EGRESS", "1") == "1"
    watched_procs = _parse_str_tuple(
        os.environ.get("AGENTWALL_SENTINEL_WATCHED_PROCS"),
        DEFAULT_WATCHED_PROC_PREFIXES,
    )

    listen_rc, listen_out = _run_cmd(["ss", "-tulnpH"])
    egress_rc, egress_out = _run_cmd(["ss", "-tnpH", "state", "established"])

    # Drop ALL capabilities (ambient + effective/permitted/inheritable) immediately after socket inspection
    _drop_ambient_capabilities()

    sensor_errors: list[str] = []
    if listen_rc != 0:
        sensor_errors.append(f"ss -tulnpH failed (exit={listen_rc})")
    if egress_rc != 0:
        sensor_errors.append(f"ss -tnpH failed (exit={egress_rc})")

    # Compute active local TCP LISTEN ports dynamically from ss output
    live_listen_ports = _extract_live_tcp_listen_ports(listen_out) if listen_rc == 0 else set()
    if os.environ.get("AGENTWALL_SENTINEL_ALLOWED_LOCAL_PORTS"):
        effective_local_inbound = allowed_local_in | live_listen_ports
    else:
        effective_local_inbound = live_listen_ports

    public_listeners = (
        parse_public_listeners(listen_out, allowed_ports=allowed_listen, allowed_udp_ports=allowed_udp)
        if listen_rc == 0
        else []
    )
    suspicious_egress = (
        parse_suspicious_egress(
            egress_out,
            watched_procs=watched_procs,
            allowed_ports=allowed_egress,
            allowed_local_ports=effective_local_inbound,
            allow_rfc1918_egress=allow_rfc1918,
        )
        if egress_rc == 0
        else []
    )
    if egress_rc == 0:
        estab_lines = [ln for ln in egress_out.splitlines() if ln.strip() and not ln.startswith(("State", "Netid"))]
        resolved_pids = sum(1 for ln in estab_lines if _extract_processes(ln))
        if len(estab_lines) >= 3 and resolved_pids == 0:
            sensor_errors.append("ss -tnpH returned 0 process PIDs (capability or HidePid restriction)")
    defense = (
        check_defense_health(service_name)
        if check_service
        else {"service": service_name, "active": True, "status": "skipped"}
    )

    dispatcher = alerts or AlertDispatcher.from_env(
        cooldown_state_file=os.environ.get(
            "AGENTWALL_SENTINEL_COOLDOWN_FILE",
            "/var/lib/agentwall-sentinel/cooldowns.json",
        )
    )

    for item in public_listeners:
        dispatcher.dispatch(
            rule="sentinel_public_listener",
            ip=f"{item['proto']}:{item['local_addr']}",
            severity="URGENT",
            title=f"Sentinel: unexpected public socket {item['local_addr']}",
            message=f"{item['reason']} (process={item['process']})",
            details=item,
        )

    for item in suspicious_egress:
        # Dedupe by (process, peer_ip, peer_port) so ephemeral client ports never bypass cooldown
        dedupe_target = f"{item['process']}:{item['peer_ip']}:{item['peer_port']}"
        dispatcher.dispatch(
            rule="sentinel_suspicious_egress",
            ip=dedupe_target,
            severity="URGENT",
            title=f"Sentinel: suspicious egress by {item['process']}",
            message=item["reason"],
            details=item,
        )

    if sensor_errors:
        dispatcher.dispatch(
            rule="sentinel_sensor_error",
            ip="ss",
            severity="URGENT",
            title="Sentinel: host socket sensor failure",
            message="; ".join(sensor_errors),
            details={"errors": sensor_errors},
        )

    if check_service and not defense["active"]:
        dispatcher.dispatch(
            rule="sentinel_defense_down",
            ip=service_name,
            severity="URGENT",
            title=f"Sentinel: {service_name} is {defense['status']}",
            message=f"AgentWall defense daemon {service_name} is not active (status={defense['status']})",
            details=defense,
        )

    report = {
        "public_listeners": public_listeners,
        "suspicious_egress": suspicious_egress,
        "defense": defense,
        "errors": sensor_errors,
        "ok": not public_listeners and not suspicious_egress and not sensor_errors and defense["active"],
    }

    if emit_json:
        print(json.dumps(report, indent=2))
    else:
        if report["ok"]:
            LOG.info("Sentinel check OK (0 public socket anomalies, 0 egress anomalies)")
        else:
            LOG.warning(
                "Sentinel findings: listeners=%d egress=%d defense_active=%s",
                len(public_listeners),
                len(suspicious_egress),
                defense["active"],
            )

    return 0 if report["ok"] else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agentwall-sentinel",
        description="AgentWall host runtime sentinel for public socket and reverse-shell egress detection.",
    )
    parser.add_argument("--json", action="store_true", help="Print findings as JSON.")
    parser.add_argument(
        "--no-service-check",
        action="store_true",
        help="Skip systemctl is-active agentwall.service check.",
    )
    parser.add_argument(
        "--service-name",
        default=os.environ.get("AGENTWALL_SERVICE_NAME", "agentwall.service"),
    )
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    return run_sentinel(
        check_service=not args.no_service_check,
        service_name=args.service_name,
        emit_json=args.json,
    )


if __name__ == "__main__":
    sys.exit(main())
