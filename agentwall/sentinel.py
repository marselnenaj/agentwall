"""AgentWall Host Runtime Sentinel.

Zero external dependencies (Python 3.10+ stdlib only).
Pure parsing functions are testable without root privileges:
- parse_public_listeners(ss_output): flags unexpected public TCP LISTEN / UDP sockets
  outside loopback (127.0.0.0/8, ::1) and Tailscale (100.64.0.0/10, fd7a:115c:a1e0::/48, %tailscale0).
- parse_suspicious_egress(ss_output, watched_procs, allowed_ports): flags unexpected
  non-443/80/53 outbound TCP connections from web/DB processes (reverse shell / C2 detection).
- Defense health check (agentwall.service active) + cooldown-deduplicated alert delivery.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import os
import re
import subprocess
import sys
from typing import Any

from .alerts import AlertDispatcher, CGNAT_NET, TAILSCALE_ULA_NET

LOG = logging.getLogger("agentwall.sentinel")

DEFAULT_ALLOWED_LISTEN_PORTS: frozenset[int] = frozenset({80, 443})
DEFAULT_ALLOWED_EGRESS_PORTS: frozenset[int] = frozenset({53, 80, 443})
DEFAULT_WATCHED_PROCS: frozenset[str] = frozenset(
    {
        "node",
        "python3",
        "python",
        "postgres",
        "caddy",
        "nginx",
        "php-fpm",
        "ruby",
        "java",
        "gunicorn",
        "uvicorn",
        "bun",
        "deno",
    }
)

PROC_RE = re.compile(r'\("([^"]+)"\s*,\s*pid=(\d+)')
PROC_NAME_ONLY_RE = re.compile(r'\("([^"]+)"')


def _split_addr_port(endpoint: str) -> tuple[str, int | None, str | None]:
    """Parse an ss endpoint token like '[fd7a:115c:a1e0::1]:443', '127.0.0.53%lo:53',
    '*:443', '0.0.0.0:5432', '[::]:80', or a CGNAT %tailscale0:22 endpoint.

    Returns (raw_ip_or_wildcard, port, interface_name_or_none).
    """
    tok = endpoint.strip()
    if not tok:
        return "", None, None

    iface: str | None = None
    # Bracketed IPv6: [addr%iface]:port
    if tok.startswith("["):
        close = tok.find("]")
        if close == -1:
            return tok, None, None
        host_part = tok[1:close]
        rest = tok[close + 1 :]
        port: int | None = None
        if rest.startswith(":"):
            p_str = rest[1:]
            port = int(p_str) if p_str.isdigit() else None
        if "%" in host_part:
            host_part, iface = host_part.split("%", 1)
        return host_part, port, iface

    # Unbracketed: split on last colon
    if ":" not in tok:
        return tok, None, None
    host_part, p_str = tok.rsplit(":", 1)
    port = int(p_str) if p_str.isdigit() else None
    if "%" in host_part:
        host_part, iface = host_part.split("%", 1)
    return host_part, port, iface


def _is_loopback_or_tailscale(host: str, iface: str | None) -> bool:
    """Return True iff host/interface is strictly loopback or Tailscale."""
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

    if ip.is_loopback:
        return True
    if isinstance(ip, ipaddress.IPv4Address) and ip in CGNAT_NET:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip in TAILSCALE_ULA_NET:
        return True
    return False


def _extract_processes(line: str) -> list[tuple[str, int | None]]:
    found: list[tuple[str, int | None]] = []
    for name, pid_str in PROC_RE.findall(line):
        found.append((name, int(pid_str)))
    if not found:
        for name in PROC_NAME_ONLY_RE.findall(line):
            found.append((name, None))
    return found


def parse_public_listeners(
    ss_output: str,
    allowed_ports: set[int] | frozenset[int] | None = None,
) -> list[dict[str, Any]]:
    """Flag unexpected TCP LISTEN or UDP sockets outside loopback & Tailscale.

    Accepts output from `ss -tulnpH` (with or without headers/process info).
    """
    allowed = DEFAULT_ALLOWED_LISTEN_PORTS if allowed_ports is None else allowed_ports
    findings: list[dict[str, Any]] = []

    for raw_line in ss_output.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("Netid") or line.startswith("State"):
            continue

        parts = line.split()
        if len(parts) < 5:
            continue

        # Handle both `ss -tulnpH` (Netid State Recv-Q Send-Q Local Peer ...)
        # and `ss -tlnpH` (State Recv-Q Send-Q Local Peer ...)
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

        if port is not None and port in allowed:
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
    watched_procs: set[str] | frozenset[str] | None = None,
    allowed_ports: set[int] | frozenset[int] | None = None,
) -> list[dict[str, Any]]:
    """Flag unexpected outbound TCP connections from watched web/DB processes.

    Accepts output from `ss -tnpH state established` or `ss -tnpH`.
    """
    watched = {p.lower() for p in (DEFAULT_WATCHED_PROCS if watched_procs is None else watched_procs)}
    allowed = DEFAULT_ALLOWED_EGRESS_PORTS if allowed_ports is None else allowed_ports
    findings: list[dict[str, Any]] = []

    for raw_line in ss_output.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("State") or line.startswith("Netid"):
            continue

        parts = line.split()
        if len(parts) < 5:
            continue

        # Handle `ss -tnpH` (ESTAB 0 0 local peer users:...)
        # or `ss -tnpH state established` (0 0 local peer users:...)
        # or `ss -antpH` (tcp ESTAB 0 0 local peer users:...)
        if parts[0].lower() in {"tcp", "tcp6"}:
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
            # Output of `ss -tnpH state established` omits the State column
            local_ep, peer_ep = parts[2], parts[3]

        procs = _extract_processes(line)
        if not procs:
            continue

        matched_procs = [(n, pid) for n, pid in procs if n.lower() in watched]
        if not matched_procs:
            continue

        peer_host, peer_port, peer_iface = _split_addr_port(peer_ep)
        if _is_loopback_or_tailscale(peer_host, peer_iface):
            continue

        if peer_port is not None and peer_port in allowed:
            continue

        # Ignore inbound connections where our LOCAL port is 80/443 (client connecting to our web server!)
        _, local_port, _ = _split_addr_port(local_ep)
        if local_port in {80, 443}:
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


def _run_cmd(argv: list[str], timeout: float = 5.0) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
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


def _parse_str_set(raw: str | None, default: frozenset[str]) -> set[str]:
    if not raw or not raw.strip():
        return set(default)
    return {p.strip().lower() for p in raw.split(",") if p.strip()}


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
    allowed_egress = _parse_int_set(
        os.environ.get("AGENTWALL_SENTINEL_ALLOWED_EGRESS_PORTS"),
        DEFAULT_ALLOWED_EGRESS_PORTS,
    )
    watched_procs = _parse_str_set(
        os.environ.get("AGENTWALL_SENTINEL_WATCHED_PROCS"),
        DEFAULT_WATCHED_PROCS,
    )

    _, listen_out = _run_cmd(["ss", "-tulnpH"])
    _, egress_out = _run_cmd(["ss", "-tnpH", "state", "established"])

    public_listeners = parse_public_listeners(listen_out, allowed_ports=allowed_listen)
    suspicious_egress = parse_suspicious_egress(
        egress_out, watched_procs=watched_procs, allowed_ports=allowed_egress
    )
    defense = check_defense_health(service_name) if check_service else {"service": service_name, "active": True, "status": "skipped"}

    dispatcher = alerts or AlertDispatcher.from_env(
        cooldown_state_file=os.environ.get(
            "AGENTWALL_SENTINEL_COOLDOWN_FILE",
            "/var/lib/agentwall/sentinel-cooldowns.json",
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
        dispatcher.dispatch(
            rule="sentinel_suspicious_egress",
            ip=f"{item['process']}:{item['peer_addr']}",
            severity="URGENT",
            title=f"Sentinel: suspicious egress by {item['process']}",
            message=item["reason"],
            details=item,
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
        "ok": not public_listeners and not suspicious_egress and defense["active"],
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
