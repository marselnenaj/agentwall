"""Tests for Python ASGI middleware and multi-stack VPS audit CLI."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "integrations" / "python"))

from agentwall.daemon import AgentWallConfig, AgentWallEngine, AgentWallServer  # noqa: E402
from agentwall_middleware import (  # noqa: E402
    AgentWallASGIMiddleware,
    normalize_ip,
    validate_loopback_base_url,
    verify_honeytoken,
)


class TestPythonASGIMiddleware(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.token = "asgi-test-token-123"
        self.hmac_secret = b"asgi-test-hmac-secret-32-bytes!!"
        self.cfg = AgentWallConfig(
            host="127.0.0.1",
            port=0,
            db_path=str(Path(self._tmpdir.name) / "aw.db"),
            hmac_secret=self.hmac_secret,
            internal_token=self.token,
        )
        self.engine = AgentWallEngine(self.cfg)
        self.server = AgentWallServer(self.engine)
        await self.server.start()
        self.base_url = f"http://127.0.0.1:{self.server.bound_port}"

    async def asyncTearDown(self) -> None:
        await self.server.stop()
        self.engine.close()
        self._tmpdir.cleanup()

    def test_loopback_ssrf_guard_and_ip_norm(self) -> None:
        self.assertEqual(validate_loopback_base_url("http://127.0.0.1:8899"), "http://127.0.0.1:8899")
        for bad in ("http://169.254.169.254", "https://evil.example", "http://10.0.0.1:8899", "http://127.evil.com:8899"):
            with self.assertRaises(ValueError):
                validate_loopback_base_url(bad)
        self.assertEqual(normalize_ip("::ffff:198.51.100.40"), "198.51.100.40")
        self.assertEqual(normalize_ip("198.51.100.40:54321"), "198.51.100.40")

    async def test_asgi_allows_real_key_and_blocks_verified_honeytoken(self) -> None:
        app_calls = 0

        async def dummy_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
            nonlocal app_calls
            app_calls += 1
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        mw = AgentWallASGIMiddleware(
            dummy_app,
            base_url=self.base_url,
            internal_token=self.token,
            hmac_secret=self.hmac_secret,
        )

        # 1. Real customer key with identical ak_live_ prefix MUST pass (0% FP)
        real_key = "ak_live_" + "12345678" * 4
        self.assertFalse(verify_honeytoken(real_key, hmac_secret=self.hmac_secret))
        sent_ok: list[dict[str, Any]] = []

        async def send_ok(msg: dict[str, Any]) -> None:
            sent_ok.append(msg)

        await mw(
            {
                "type": "http",
                "method": "GET",
                "path": "/api/items",
                "query_string": b"",
                "headers": [(b"authorization", f"Bearer {real_key}".encode("ascii"))],
                "client": ("198.51.100.20", 54321),
            },
            None,
            send_ok,
        )
        self.assertEqual(sent_ok[0]["status"], 200)
        self.assertEqual(app_calls, 1)

        # 2. Cryptographically verified honeytoken -> instant 403 & ban synced to daemon
        minted = self.engine.mint_canary_token("198.51.100.21")
        self.assertTrue(verify_honeytoken(minted, hmac_secret=self.hmac_secret))
        sent_ban: list[dict[str, Any]] = []

        async def send_ban(msg: dict[str, Any]) -> None:
            sent_ban.append(msg)

        await mw(
            {
                "type": "http",
                "method": "GET",
                "path": "/api/items",
                "query_string": b"",
                "headers": [(b"authorization", f"Bearer {minted}".encode("ascii"))],
                "client": ("::ffff:198.51.100.21", 54322),
            },
            None,
            send_ban,
        )
        self.assertEqual(sent_ban[0]["status"], 403)
        self.assertEqual(app_calls, 1)
        self.assertTrue(mw.is_banned("198.51.100.21"))
        await asyncio.sleep(0.15)
        self.assertIsNotNone(self.engine.is_banned("198.51.100.21"))

        # 3. Reverse-proxy self-DoS immunity: honeytoken from 127.0.0.1 returns 403 WITHOUT banning 127.0.0.1!
        sent_loop_trap: list[dict[str, Any]] = []
        await mw(
            {
                "type": "http",
                "method": "GET",
                "path": "/api/items",
                "query_string": b"",
                "headers": [(b"authorization", f"Bearer {minted}".encode("ascii"))],
                "client": ("127.0.0.1", 54323),
            },
            None,
            lambda m: sent_loop_trap.append(m) or asyncio.sleep(0),
        )
        self.assertEqual(sent_loop_trap[0]["status"], 403)
        self.assertFalse(mw.is_banned("127.0.0.1"))

        # 4. Round 4 L-1 & M-1: 0.0.0.0/8 & :: are protected, and cross-site 4xx lure/exploit does NOT ban victim!
        from agentwall_middleware import is_protected_ip
        for prot in ("0.0.0.0", "0.1.2.3", "::", "::ffff:0.0.0.0"):
            self.assertTrue(is_protected_ip(prot))

        async def app_404(scope: dict[str, Any], receive: Any, send: Any) -> None:
            await send({"type": "http.response.start", "status": 404, "headers": []})
            await send({"type": "http.response.body", "body": b"not found"})

        mw_404 = AgentWallASGIMiddleware(
            app_404,
            base_url=self.base_url,
            internal_token=self.token,
            hmac_secret=self.hmac_secret,
            flush_interval_sec=0.05,
        )
        victim_ip = "198.51.100.222"
        for p in ("/_ops/v2/export", "/%2e%2e/etc/passwd", "/%2e%2e/etc/passwd"):
            sent_404: list[dict[str, Any]] = []
            await mw_404(
                {
                    "type": "http",
                    "method": "GET",
                    "path": p,
                    "query_string": b"",
                    "headers": [(b"sec-fetch-site", b"cross-site"), (b"sec-fetch-dest", b"image")],
                    "client": (victim_ip, 55555),
                },
                None,
                lambda m: sent_404.append(m) or asyncio.sleep(0),
            )
        await asyncio.sleep(0.2)
        self.assertFalse(mw_404.is_banned(victim_ip))
        self.assertIsNone(self.engine.is_banned(victim_ip))

        # 5. ASGI middleware forwards bounded user_agent & host on 4xx telemetry -> catches autonomous agent UA + probes
        agent_ip = "198.51.100.223"
        for i in range(3):
            sent_ag: list[dict[str, Any]] = []
            await mw_404(
                {
                    "type": "http",
                    "method": "GET",
                    "path": f"/probe-agent-{i}",
                    "query_string": b"",
                    "headers": [(b"user-agent", b"norma/0.4"), (b"host", b"api.example.com")],
                    "client": (agent_ip, 55556),
                },
                None,
                lambda m: sent_ag.append(m) or asyncio.sleep(0),
            )
        await asyncio.sleep(0.2)
        ban_ag = self.engine.is_banned(agent_ip)
        self.assertIsNotNone(ban_ag)
        assert ban_ag is not None
        self.assertEqual(ban_ag["rule"], "agent_ua_burst")

        # 6. Per-header token budget: dummy tokens in X-Auth-Token cannot mask Authorization
        dummies = " ".join(f"ak_live_{i:032x}" for i in range(20)).encode("ascii")
        sent_pad: list[dict[str, Any]] = []
        await mw(
            {
                "type": "http",
                "method": "GET",
                "path": "/api/items",
                "query_string": b"",
                "headers": [
                    (b"x-auth-token", dummies),
                    (b"authorization", f"Bearer {minted}".encode("ascii")),
                ],
                "client": ("198.51.100.224", 55557),
            },
            None,
            lambda m: sent_pad.append(m) or asyncio.sleep(0),
        )
        self.assertEqual(sent_pad[0]["status"], 403)
        self.assertTrue(mw.is_banned("198.51.100.224"))

        # 7. Cross-site simple POST (sendBeacon) with URL token returns 403 WITHOUT banning victim
        sent_post_cs: list[dict[str, Any]] = []
        await mw(
            {
                "type": "http",
                "method": "POST",
                "path": "/api/items",
                "query_string": f"k={minted}".encode("ascii"),
                "headers": [
                    (b"sec-fetch-site", b"cross-site"),
                    (b"sec-fetch-mode", b"no-cors"),
                    (b"sec-fetch-dest", b"empty"),
                    (b"content-type", b"text/plain"),
                ],
                "client": ("198.51.100.225", 55558),
            },
            None,
            lambda m: sent_post_cs.append(m) or asyncio.sleep(0),
        )
        self.assertEqual(sent_post_cs[0]["status"], 403)
        self.assertFalse(mw.is_banned("198.51.100.225"))

    def test_multi_stack_audit_cli_json_output(self) -> None:
        proc = subprocess.run(
            ["bash", str(REPO_ROOT / "cli" / "agentwall-audit.sh"), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertIn(proc.returncode, (0, 1, 2))
        doc = json.loads(proc.stdout)
        self.assertIn("summary", doc)
        ids = {c["id"] for c in doc["checks"]}
        for expected in ("public_tcp_ports", "firewall", "ssh_hardening", "docker_exposure", "world_readable_secrets"):
            self.assertIn(expected, ids)


if __name__ == "__main__":
    unittest.main()
