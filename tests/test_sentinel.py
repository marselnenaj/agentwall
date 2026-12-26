"""Unit tests for AgentWall host runtime sentinel (no root required)."""

from __future__ import annotations

import unittest

from agentwall.sentinel import parse_public_listeners, parse_suspicious_egress


_CGNAT_SSH = "100.64.12.34"  # leak-guard:allow
_CGNAT_SRC = "100.64.1.5"  # leak-guard:allow
_CGNAT_DST = "100.64.1.9"  # leak-guard:allow

SAMPLE_LISTENERS = f"""\
Netid State  Recv-Q Send-Q Local Address:Port                  Peer Address:Port Process
tcp   LISTEN 0      4096   127.0.0.1:8899                      0.0.0.0:*         users:(("python3",pid=412,fd=6))
tcp   LISTEN 0      4096   127.0.0.53%lo:53                    0.0.0.0:*         users:(("systemd-resolve",pid=210,fd=14))
tcp   LISTEN 0      128    [::1]:5432                          [::]:*            users:(("postgres",pid=501,fd=7))
tcp   LISTEN 0      128    {_CGNAT_SSH}:22                     0.0.0.0:*         users:(("sshd",pid=301,fd=3))
tcp   LISTEN 0      128    [fd7a:115c:a1e0:ab12::1]:9100       [::]:*            users:(("node_exporter",pid=612,fd=4))
tcp   LISTEN 0      128    0.0.0.0%tailscale0:2222             0.0.0.0:*         users:(("sshd",pid=302,fd=5))
tcp   LISTEN 0      4096   *:80                                *:*               users:(("caddy",pid=700,fd=8))
tcp   LISTEN 0      4096   *:443                               *:*               users:(("caddy",pid=700,fd=9))
tcp   LISTEN 0      128    0.0.0.0:5432                        0.0.0.0:*         users:(("postgres",pid=501,fd=8))
tcp   LISTEN 0      128    [::]:6379                           [::]:*            users:(("redis-server",pid=811,fd=6))
udp   UNCONN 0      0      0.0.0.0:9999                        0.0.0.0:*         users:(("nc",pid=999,fd=3))
udp   UNCONN 0      0      0.0.0.0:41641                       0.0.0.0:*         users:(("tailscaled",pid=250,fd=11))
udp   UNCONN 0      0      100.100.100.100:53                  0.0.0.0:*         users:(("tailscaled",pid=250,fd=12))
tcp   LISTEN 0      128    [::]%tailscale0:22                  [::]:*            users:(("sshd",pid=303,fd=4))
udp   UNCONN 0      0      [fe80::1a2b:3c4d:5e6f:7080]%enp6s0:546 [::]:*         users:(("systemd-network",pid=110,fd=9))
"""

SAMPLE_EGRESS = f"""\
ESTAB 0 0 10.0.0.5:48112               1.1.1.1:443                      users:(("node",pid=1001,fd=19))
ESTAB 0 0 10.0.0.5:48113               10.0.0.20:5432                   users:(("node",pid=1001,fd=18))
ESTAB 0 0 10.0.0.5:48114               93.184.216.34:80                 users:(("python3.12",pid=1002,fd=11))
ESTAB 0 0 127.0.0.1:51234              127.0.0.1:5432                   users:(("node",pid=1001,fd=20))
ESTAB 0 0 {_CGNAT_SRC}:51235             {_CGNAT_DST}:5432                  users:(("node",pid=1001,fd=21))
ESTAB 0 0 [fd7a:115c:a1e0::1]:51236    [fd7a:115c:a1e0::2]:5432         users:(("python3",pid=1002,fd=15))
ESTAB 0 0 203.0.113.10:443             198.51.100.8:55432               users:(("caddy",pid=700,fd=25))
ESTAB 0 0 10.0.0.5:54321               198.51.100.99:4444               users:(("node",pid=1001,fd=29))
ESTAB 0 0 10.0.0.5:54322               203.0.113.77:1337                users:(("postgres",pid=501,fd=31))
ESTAB 0 0 [2001:db8::1]:54323          [2001:db8::9]:9001               users:(("python3.12",pid=1002,fd=33))
ESTAB 0 0 10.0.0.5:54324               198.51.100.99:4444               users:(("backup-agent",pid=2000,fd=9))
tcp   ESTAB 0 0 10.0.0.5:1234
"""


class TestSentinelParsers(unittest.TestCase):
    def test_parse_public_listeners_allows_loopback_tailscale_and_web(self) -> None:
        findings = parse_public_listeners(SAMPLE_LISTENERS)
        flagged_addrs = {f["local_addr"] for f in findings}

        # Loopback, IPv4 Tailscale CGNAT, IPv6 Tailscale ULA, %tailscale0, and ports 80/443 are safe
        self.assertNotIn("127.0.0.1:8899", flagged_addrs)
        self.assertNotIn("127.0.0.53%lo:53", flagged_addrs)
        self.assertNotIn("[::1]:5432", flagged_addrs)
        self.assertNotIn(f"{_CGNAT_SSH}:22", flagged_addrs)
        self.assertNotIn("[fd7a:115c:a1e0:ab12::1]:9100", flagged_addrs)
        self.assertNotIn("0.0.0.0%tailscale0:2222", flagged_addrs)
        self.assertNotIn("*:80", flagged_addrs)
        self.assertNotIn("*:443", flagged_addrs)
        self.assertNotIn("100.100.100.100:53", flagged_addrs)

        # Exposed DB, Redis, and UDP listener MUST be flagged
        self.assertEqual(
            flagged_addrs,
            {"0.0.0.0:5432", "[::]:6379", "0.0.0.0:9999"},
        )
        by_addr = {f["local_addr"]: f for f in findings}
        self.assertEqual(by_addr["0.0.0.0:5432"]["process"], "postgres")
        self.assertEqual(by_addr["[::]:6379"]["port"], 6379)
        self.assertEqual(by_addr["0.0.0.0:9999"]["proto"], "udp")

    def test_parse_suspicious_egress_detects_reverse_shells(self) -> None:
        findings = parse_suspicious_egress(SAMPLE_EGRESS)
        self.assertEqual(len(findings), 3)

        summary = {(f["process"], f["peer_ip"], f["peer_port"], f["pid"]) for f in findings}
        self.assertEqual(
            summary,
            {
                ("node", "198.51.100.99", 4444, 1001),
                ("postgres", "203.0.113.77", 1337, 501),
                ("python3.12", "2001:db8::9", 9001, 1002),
            },
        )

    def test_parse_suspicious_egress_handles_state_established_format(self) -> None:
        # `ss -tnpH state established` omits the State column
        raw = '0 0 10.0.0.5:41000 198.51.100.12:8443 users:(("node",pid=4242,fd=18))\n'
        findings = parse_suspicious_egress(raw)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["process"], "node")
        self.assertEqual(findings[0]["peer_port"], 8443)
        self.assertEqual(findings[0]["pid"], 4242)

    def test_parse_suspicious_egress_catches_dropped_tunnel_and_agent_binaries(self) -> None:
        raw = (
            'ESTAB 0 0 10.0.0.5:42001 198.51.100.80:8787 users:(("artex",pid=3101,fd=9))\n'
            'ESTAB 0 0 10.0.0.5:42002 198.51.100.81:7000 users:(("chisel",pid=3102,fd=7))\n'
            'ESTAB 0 0 10.0.0.5:42003 198.51.100.82:8080 users:(("frpc",pid=3103,fd=6))\n'
        )
        findings = parse_suspicious_egress(raw)
        procs = {f["process"] for f in findings}
        self.assertEqual(procs, {"artex", "chisel", "frpc"})

    def test_run_sentinel_fails_closed_when_ss_errors(self) -> None:
        import unittest.mock as _mock
        from agentwall.alerts import AlertDispatcher
        from agentwall.sentinel import run_sentinel

        alerts = AlertDispatcher()
        with _mock.patch("agentwall.sentinel._run_cmd", return_value=(127, "")):
            rc = run_sentinel(alerts=alerts, check_service=False, emit_json=False)
        self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
