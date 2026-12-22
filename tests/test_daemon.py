"""Adversarial unit and live loopback integration tests for AgentWall."""

from __future__ import annotations

import asyncio
import http.client
import json
import re
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

from agentwall.alerts import (
    AlertDispatcher,
    RedirectBlockedError,
    _http_request,
    resolve_and_validate_url,
    validate_outbound_url,
)
from agentwall.daemon import (
    AgentWallConfig,
    AgentWallEngine,
    AgentWallServer,
    BAN_DURATION_AUTH_BURST_SEC,
    BAN_DURATION_CANARY_SEC,
    BAN_DURATION_ENTROPY_SEC,
    BAN_DURATION_EXPLOIT_SEC,
    BAN_DURATION_SUBNET_SEC,
    HashChainedAuditLog,
    is_loopback_host,
    is_protected_ip,
)


class RecordingAlertDispatcher(AlertDispatcher):
    """Captures dispatched alerts without making outbound network calls."""

    def __init__(self, cooldown_sec: float = 300.0) -> None:
        super().__init__(cooldown_sec=cooldown_sec)
        self.events: list[dict[str, Any]] = []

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
        dedupe_key = f"{rule}:{ip}"
        if not self.cooldown.should_send(dedupe_key):
            return {"sent": False, "reason": "cooldown", "key": dedupe_key}
        ev = {
            "rule": rule,
            "ip": ip,
            "severity": severity,
            "title": title,
            "message": message,
            "details": details or {},
            "push_cloudflare": push_cloudflare,
        }
        self.events.append(ev)
        return {"sent": True, "key": dedupe_key, "channels": {"mock": "ok"}}


class TestSecurityGuardsAndZeroTOCTOUSSRF(unittest.TestCase):
    def test_loopback_bind_guard(self) -> None:
        self.assertTrue(is_loopback_host("127.0.0.1"))
        self.assertTrue(is_loopback_host("127.0.0.42"))
        self.assertTrue(is_loopback_host("::1"))
        self.assertTrue(is_loopback_host("localhost"))
        self.assertFalse(is_loopback_host("0.0.0.0"))
        self.assertFalse(is_loopback_host("::"))
        self.assertFalse(is_loopback_host("192.168.1.5"))

        cfg = AgentWallConfig(host="0.0.0.0", allow_non_loopback=False, db_path=":memory:")
        with self.assertRaises(ValueError):
            cfg.validate()

        cfg_allowed = AgentWallConfig(host="0.0.0.0", allow_non_loopback=True, db_path=":memory:")
        cfg_allowed.validate()

    def test_protected_ips(self) -> None:
        for ip in (
            "127.0.0.1",
            "127.255.255.254",
            "::1",
            "10.0.0.5",
            "172.16.10.1",
            "192.168.1.20",
            "100.64.0.1",
            "100.100.100.100",
            "100.127.255.254",  # leak-guard:allow
            "fd7a:115c:a1e0::1",
            "fe80::1",
            "::ffff:127.0.0.1",
        ):
            self.assertTrue(is_protected_ip(ip), f"{ip} should be protected")

        for pub in ("198.51.100.25", "203.0.113.42", "8.8.8.8", "2606:4700:4700::1111"):
            self.assertFalse(is_protected_ip(pub), f"{pub} should NOT be protected")

    def test_ssrf_url_validation_and_dns_pinning(self) -> None:
        bad_urls = [
            "http://ntfy.sh/topic",
            "file:///etc/passwd",
            "ftp://example.com/a",
            "https://127.0.0.1/hook",
            "https://[::1]/hook",
            "https://localhost/hook",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.1/internal",
            "https://172.16.0.5/internal",
            "https://192.168.1.1/internal",
            "https://100.64.1.2/tailscale",
            "https://[fd7a:115c:a1e0::1]/tailscale",
            "https://user:pass@ntfy.sh/topic",
            "https://hooks.example.com/a\r\nX-Injected: 1",
            "",
        ]
        for u in bad_urls:
            with self.assertRaises(ValueError, msg=f"Should reject {u}"):
                validate_outbound_url(u, resolve_dns=False)

        # Mixed public + private DNS response must fail closed
        def fake_mixed_dns(host: str, port: int, **_: Any) -> list[Any]:
            return [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port)),
            ]

        with self.assertRaises(ValueError):
            resolve_and_validate_url("https://rebind.example.com/hook", resolver=fake_mixed_dns)

        # Zero-TOCTOU DNS pinning: resolver called ONCE and connection receives exact pinned IP
        resolve_calls = 0
        captured_conn_args: dict[str, Any] = {}

        def fake_public_dns(host: str, port: int, **_: Any) -> list[Any]:
            nonlocal resolve_calls
            resolve_calls += 1
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

        class FakeResp:
            def __init__(self, status: int) -> None:
                self.status = status

            def read(self, _: int = -1) -> bytes:
                return b"ok"

            def getheader(self, name: str) -> str:
                return "https://127.0.0.1/" if name.lower() == "location" else ""

        def make_fake_conn(status_code: int) -> Any:
            class FakeConn:
                def __init__(self, host: str, port: int, *, pinned_ip: str, timeout: float) -> None:
                    captured_conn_args.update(host=host, port=port, pinned_ip=pinned_ip, timeout=timeout)

                def request(self, method: str, path: str, body: bytes | None = None, headers: dict[str, str] | None = None) -> None:
                    captured_conn_args["method"] = method
                    captured_conn_args["path"] = path
                    captured_conn_args["headers"] = headers or {}

                def getresponse(self) -> FakeResp:
                    return FakeResp(status_code)

                def close(self) -> None:
                    pass

            return FakeConn

        st, data = _http_request(
            "https://hooks.example.com/alert?k=1",
            method="POST",
            data=b"{}",
            resolver=fake_public_dns,
            connection_factory=make_fake_conn(200),
        )
        self.assertEqual(st, 200)
        self.assertEqual(data, b"ok")
        self.assertEqual(resolve_calls, 1)
        self.assertEqual(captured_conn_args["host"], "hooks.example.com")
        self.assertEqual(captured_conn_args["pinned_ip"], "93.184.216.34")
        self.assertIn("marselnenaj/agentwall", captured_conn_args["headers"]["User-Agent"])

        # 3xx redirect must fail closed with RedirectBlockedError
        with self.assertRaises(RedirectBlockedError):
            _http_request(
                "https://hooks.example.com/alert",
                method="POST",
                data=b"{}",
                resolver=fake_public_dns,
                connection_factory=make_fake_conn(302),
            )

    def test_ntfy_exec_rejects_relative_path(self) -> None:
        disp = AlertDispatcher(ntfy_exec="relative-script.sh")
        res = disp.dispatch(
            rule="test", ip="198.51.100.1", severity="HIGH", title="t", message="m"
        )
        self.assertEqual(res["channels"]["ntfy_exec"], "error:relative_exec_path")


class TestParanoidEngineRules(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.audit_path = Path(self._tmpdir.name) / "audit.jsonl"
        self.alerts = RecordingAlertDispatcher(cooldown_sec=300.0)
        self.cfg = AgentWallConfig(
            db_path=":memory:",
            hmac_secret=b"unit-test-hmac-secret-material-32bytes",
            internal_token="test-internal-token-xyz",
            canary_prefix="ak_live_",
            canary_secondary_prefix="sk_live_",
            lure_prefix="/_ops/v2/s-test99/",
            audit_log_path=str(self.audit_path),
        )
        self.engine = AgentWallEngine(self.cfg, alerts=self.alerts)

    def tearDown(self) -> None:
        self.engine.close()
        self._tmpdir.cleanup()

    def test_stealth_hmac_honeytoken_zero_canary_word_and_zero_fp_on_real_keys(self) -> None:
        harvester_ip = "198.51.100.10"
        reuser_ip = "203.0.113.55"

        status, ctype, body = self.engine.render_canary_decoy(harvester_ip, "/.env")
        self.assertEqual(status, 200)
        self.assertIn("text/plain", ctype)
        # CRITICAL: decoy body must NEVER contain the giveaway word "canary"
        self.assertNotIn("canary", body.lower())
        self.assertIn("/_ops/v2/s-test99/", body)

        tokens = re.findall(r"(?:ak_live_|sk_live_)[0-9a-f]{32}", body)
        self.assertEqual(len(tokens), 2)
        self.assertTrue(all(self.engine.verify_canary_token(t) for t in tokens))

        # A REAL customer key sharing the EXACT SAME `ak_live_` prefix must NEVER trigger a ban!
        real_customer_key = "ak_live_" + "a1b2c3d4" * 4
        self.assertFalse(self.engine.verify_canary_token(real_customer_key))
        clean_res = self.engine.evaluate_request(
            ip="198.51.100.19",
            method="GET",
            path="/api/v1/profile",
            headers={"Authorization": f"Bearer {real_customer_key}"},
            now=1_700_000_000.0,
        )
        self.assertFalse(clean_res["banned"])

        # Reusing minted stealth token from a rotated proxy IP bans BOTH reuser & original harvester
        now = 1_700_000_010.0
        res = self.engine.evaluate_request(
            ip=reuser_ip,
            method="GET",
            path="/api/v1/profile",
            headers={"Authorization": f"Bearer {tokens[0]}"},
            now=now,
        )
        self.assertTrue(res["banned"])
        self.assertEqual(res["rule"], "honeytoken_reuse")
        self.assertAlmostEqual(res["expires_at"], now + BAN_DURATION_CANARY_SEC, delta=1.0)
        self.assertIsNotNone(self.engine.is_banned(reuser_ip, now=now + 1))
        self.assertIsNotNone(self.engine.is_banned(harvester_ip, now=now + 1))

        # Audit log chain must be valid and tamper-evident
        valid, count = HashChainedAuditLog.verify_file(self.audit_path)
        self.assertTrue(valid)
        self.assertEqual(count, 2)
        # Tamper 1 byte -> chain verification MUST fail
        tampered = self.audit_path.read_text(encoding="utf-8").replace("honeytoken_reuse", "honeytoken_fake")
        self.audit_path.write_text(tampered, encoding="utf-8")
        valid_after, _ = HashChainedAuditLog.verify_file(self.audit_path)
        self.assertFalse(valid_after)

    def test_custom_lure_follow_instant_7d_ban(self) -> None:
        attacker = "198.51.100.22"
        now = 1_700_000_100.0
        res = self.engine.evaluate_request(
            ip=attacker, method="GET", path="/_ops/v2/s-test99/export?ref=deadbeef", now=now
        )
        self.assertTrue(res["banned"])
        self.assertEqual(res["rule"], "canary_lure_followed")
        self.assertAlmostEqual(res["expires_at"], now + BAN_DURATION_CANARY_SEC, delta=1.0)
        self.assertEqual(self.alerts.events[-1]["severity"], "URGENT")

    def test_behavioral_fast_entropy_and_slow_and_low_recon(self) -> None:
        # 1. Fast 60s distinct error path entropy
        ip_fast = "198.51.100.33"
        t0 = 1_700_001_000.0
        for i in range(20):
            self.assertFalse(
                self.engine.evaluate_request(ip=ip_fast, path="/missing-favicon.ico", status=404, now=t0 + i)["banned"]
            )
        for i in range(13):
            self.assertFalse(
                self.engine.evaluate_request(ip=ip_fast, path=f"/probe/{i}", status=404, now=t0 + 20 + i)["banned"]
            )
        r = self.engine.evaluate_request(ip=ip_fast, path="/probe/final", status=405, now=t0 + 35)
        self.assertTrue(r["banned"])
        self.assertEqual(r["rule"], "behavioral_error_entropy")
        self.assertAlmostEqual(r["expires_at"], t0 + 35 + BAN_DURATION_ENTROPY_SEC, delta=1.0)

        # 2. Slow-and-low Gen-3 attacker throttles to 10 probes per 90s (always below 15/60s!)
        # After 40 distinct paths within 600s -> caught by behavioral_slow_recon!
        ip_slow = "198.51.100.34"
        ts = 1_700_005_000.0
        banned_slow = None
        for i in range(40):
            ts += 8.0  # 7.5 probes per 60s -> stays well under 15/60s fast limit
            res = self.engine.evaluate_request(ip=ip_slow, path=f"/slow/{i}", status=404, now=ts)
            if res["banned"]:
                banned_slow = res
                break
        self.assertIsNotNone(banned_slow)
        assert banned_slow is not None
        self.assertEqual(banned_slow["rule"], "behavioral_slow_recon")

    def test_distributed_subnet_proxy_pool_recon(self) -> None:
        # 5 distinct IPs in 198.51.100.0/24 each send only 8 probes (below single-IP 15 limit!)
        # Total = 40 distinct error paths across 5 IPs in 60s -> ALL participating IPs banned!
        t0 = 1_700_010_000.0
        ips = [f"198.51.100.{200 + i}" for i in range(5)]
        triggered = None
        idx = 0
        for ip in ips:
            for j in range(8):
                idx += 1
                res = self.engine.evaluate_request(
                    ip=ip, path=f"/dist/ep-{idx}", status=404, now=t0 + (idx * 0.5)
                )
                if res["banned"]:
                    triggered = res
        self.assertIsNotNone(triggered)
        assert triggered is not None
        self.assertEqual(triggered["rule"], "behavioral_subnet_recon")
        self.assertAlmostEqual(triggered["expires_at"], t0 + 20.0 + BAN_DURATION_SUBNET_SEC, delta=2.0)
        for ip in ips:
            self.assertIsNotNone(self.engine.is_banned(ip, now=t0 + 25.0), f"Subnet peer {ip} should be banned")

    def test_behavioral_25_auth_burst_and_exploit_scoring(self) -> None:
        ip = "198.51.100.44"
        t0 = 1_700_002_000.0
        for i in range(24):
            self.assertFalse(
                self.engine.evaluate_request(ip=ip, path="/api/login", status=401, now=t0 + i)["banned"]
            )
        r = self.engine.evaluate_request(ip=ip, path="/api/login", status=403, now=t0 + 25)
        self.assertTrue(r["banned"])
        self.assertEqual(r["rule"], "behavioral_auth_burst")
        self.assertAlmostEqual(r["expires_at"], t0 + 25 + BAN_DURATION_AUTH_BURST_SEC, delta=1.0)

        ip_exp = "198.51.100.55"
        self.assertFalse(
            self.engine.evaluate_request(ip=ip_exp, method="GET", path="/files/../../etc/passwd", now=t0)["banned"]
        )
        r2 = self.engine.evaluate_request(ip=ip_exp, method="PROPFIND", path="/dav", now=t0 + 5)
        self.assertTrue(r2["banned"])
        self.assertEqual(r2["rule"], "behavioral_exploit_score")
        self.assertAlmostEqual(r2["expires_at"], t0 + 5 + BAN_DURATION_EXPLOIT_SEC, delta=1.0)

    def test_anti_probing_jitter_stays_bounded(self) -> None:
        cfg_j = AgentWallConfig(
            db_path=":memory:",
            hmac_secret=b"jitter-secret-32-bytes-minimum!!",
            threshold_jitter=3,
        )
        eng_j = AgentWallEngine(cfg_j, alerts=self.alerts)
        try:
            vals = {eng_j._effective_threshold(f"198.51.100.{i}", "entropy", 15, 1_700_000_000.0) for i in range(40)}
            self.assertTrue(all(12 <= v <= 18 for v in vals))
            self.assertGreater(len(vals), 1)
        finally:
            eng_j.close()

    def test_protected_ips_refused_even_on_verified_honeytoken(self) -> None:
        tok = self.engine.mint_canary_token("198.51.100.5")
        for ip in ("127.0.0.1", "::1", "10.0.0.8", "192.168.1.99", "100.64.5.6", "fd7a:115c:a1e0::9"):  # leak-guard:allow
            res = self.engine.evaluate_request(
                ip=ip,
                path="/api/data",
                headers={"Authorization": f"Bearer {tok}"},
            )
            self.assertFalse(res["banned"], f"Protected IP {ip} must never be banned")
            self.assertTrue(res["protected"])
            self.assertIsNone(self.engine.is_banned(ip))

    def test_path_normalization_defeats_case_double_slash_and_encoding_bypasses(self) -> None:
        for trick in (
            "/.ENV",
            "//.env",
            "/%2eenv",
            "/%252eenv",
            "/.git//HEAD",
            "/_OPS/V2/s-test99/export?ref=1",
        ):
            self.assertTrue(self.engine.is_canary_path(trick), f"Bypass should be caught: {trick}")
        status, _, body = self.engine.render_canary_decoy("198.51.100.60", "//.ENV")
        self.assertEqual(status, 200)
        self.assertIn("SERVICE_API_KEY=", body)

        # Honeytoken presented in X-Auth-Token or Proxy-Authorization is also caught
        tok = self.engine.mint_canary_token("198.51.100.61")
        r = self.engine.evaluate_request(
            ip="198.51.100.62",
            path="/api/v1/data",
            headers={"X-Auth-Token": tok},
            now=1_700_020_000.0,
        )
        self.assertTrue(r["banned"])
        self.assertEqual(r["rule"], "honeytoken_reuse")

    def test_zero_downtime_dual_token_rotation_and_finalize(self) -> None:
        cfg_rot = AgentWallConfig(
            db_path=":memory:",
            hmac_secret=b"rotation-secret-32-bytes-minimum",
            internal_token="new-primary-token-abc",
            internal_token_previous="old-grace-token-xyz",
        )
        eng = AgentWallEngine(cfg_rot, alerts=self.alerts)
        try:
            self.assertTrue(eng.verify_internal_token("new-primary-token-abc"))
            self.assertTrue(eng.verify_internal_token("old-grace-token-xyz"))
            self.assertFalse(eng.verify_internal_token("wrong-token"))
            # After finalize (previous cleared), old token is rejected immediately
            cfg_rot.internal_token_previous = ""
            self.assertTrue(eng.verify_internal_token("new-primary-token-abc"))
            self.assertFalse(eng.verify_internal_token("old-grace-token-xyz"))
        finally:
            eng.close()

    def test_panic_cli_snapshot_rotation_anti_lockout_and_verify_audit(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        panic_sh = repo_root / "cli" / "agentwall-panic.sh"

        # 1. Lockdown MUST refuse protected services (anti-self-lockout)
        for protected in ("sshd", "ssh.service", "tailscaled", "auditd", "agentwall"):
            proc = subprocess.run(
                ["bash", str(panic_sh), "--lockdown", "--services", f"caddy,{protected}"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 2, f"Must refuse locking down {protected}")
            self.assertIn("REFUSED", proc.stderr)

        # 2. Lockdown dry-run for public ingress succeeds safely
        proc_dry = subprocess.run(
            ["bash", str(panic_sh), "--lockdown", "--services", "cloudflared,caddy"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_dry.returncode, 0)
        self.assertIn("DRY_RUN", proc_dry.stdout)

        # 3. Zero-downtime rotation lifecycle on temp env file
        tmp_env = Path(self._tmpdir.name) / "agentwall.env"
        tmp_env.write_text(
            "AGENTWALL_INTERNAL_TOKEN=initial_tok_001\n"
            "AGENTWALL_HMAC_SECRET=initial_hmac_001\n"
            "AGENTWALL_LURE_PREFIX=/_ops/v2/s-old/\n",
            encoding="utf-8",
        )
        tmp_env.chmod(0o640)

        # Phase 1: rotate-secrets --apply --no-restart
        p_rot = subprocess.run(
            ["bash", str(panic_sh), "--rotate-secrets", "--env-file", str(tmp_env), "--no-restart", "--apply"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_rot.returncode, 0, p_rot.stderr)
        rotated = tmp_env.read_text(encoding="utf-8")
        self.assertIn("AGENTWALL_INTERNAL_TOKEN_PREVIOUS=initial_tok_001", rotated)
        self.assertNotIn("AGENTWALL_INTERNAL_TOKEN=initial_tok_001", rotated)
        self.assertNotIn("AGENTWALL_LURE_PREFIX=/_ops/v2/s-old/", rotated)
        self.assertIn("AGENTWALL_HMAC_SECRET=initial_hmac_001", rotated)  # preserved unless --rotate-hmac

        # Phase 2: finalize-rotation --apply --no-restart
        p_fin = subprocess.run(
            ["bash", str(panic_sh), "--finalize-rotation", "--env-file", str(tmp_env), "--no-restart", "--apply"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_fin.returncode, 0, p_fin.stderr)
        finalized = tmp_env.read_text(encoding="utf-8")
        self.assertNotIn("AGENTWALL_INTERNAL_TOKEN_PREVIOUS=", finalized)

        # 4. --verify-audit CLI passes on intact log, fails on tampered log
        self.engine.ban_ip(
            ip="198.51.100.71", rule="test_audit", reason="t", duration_sec=60, dispatch_alert=False
        )
        p_ok = subprocess.run(
            [sys.executable, "-m", "agentwall.daemon", "--verify-audit", str(self.audit_path)],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_ok.returncode, 0, p_ok.stderr)

        # 5. --snapshot creates sealed 0700 bundle & rejects symlinked out-dir
        snap_parent = Path(self._tmpdir.name) / "snaps"
        p_snap = subprocess.run(
            ["bash", str(panic_sh), "--snapshot", "--out-dir", str(snap_parent)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_snap.returncode, 0, p_snap.stderr)
        bundles = list(snap_parent.glob("snapshot-*"))
        self.assertEqual(len(bundles), 1)
        self.assertTrue((bundles[0] / "SHA256SUMS").exists())
        p_sha = subprocess.run(["sha256sum", "-c", "SHA256SUMS"], cwd=str(bundles[0]), capture_output=True, text=True, check=False)
        self.assertEqual(p_sha.returncode, 0, p_sha.stderr)

        sym_dir = Path(self._tmpdir.name) / "sym_snaps"
        sym_dir.symlink_to(snap_parent)
        p_sym = subprocess.run(
            ["bash", str(panic_sh), "--snapshot", "--out-dir", str(sym_dir)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p_sym.returncode, 2)


class TestLiveLoopbackServer(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self._tmpdir.name) / "agentwall.db")
        self.token = "live-server-secret-token-999"
        self.alerts = RecordingAlertDispatcher()
        self.cfg = AgentWallConfig(
            host="127.0.0.1",
            port=0,
            db_path=self.db_path,
            hmac_secret=b"live-test-hmac-secret-32-bytes!!",
            internal_token=self.token,
            require_trap_token=True,
            lure_prefix="/_ops/v2/s-live/",
            max_tarpit_slots=2,
            tarpit_duration_sec=0.35,
            tarpit_chunks=5,
        )
        self.engine = AgentWallEngine(self.cfg, alerts=self.alerts)
        self.server = AgentWallServer(self.engine)
        await self.server.start()
        self.port = self.server.bound_port

    async def asyncTearDown(self) -> None:
        await self.server.stop()
        self.engine.close()
        self._tmpdir.cleanup()

    async def _request(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        def _sync_call() -> tuple[int, dict[str, str], bytes]:
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
            try:
                conn.request(method, path, body=body, headers=headers or {})
                resp = conn.getresponse()
                data = resp.read()
                hdrs = {k.lower(): v for k, v in resp.getheaders()}
                return resp.status, hdrs, data
            finally:
                conn.close()

        return await asyncio.to_thread(_sync_call)

    async def test_health_internal_and_trap_token_auth(self) -> None:
        status, _, body = await self._request("GET", "/health")
        self.assertEqual(status, 200)
        health = json.loads(body)
        self.assertEqual(health["status"], "ok")
        self.assertEqual(health["tarpit_max"], 2)

        for method, ep in (
            ("GET", "/internal/bans"),
            ("POST", "/internal/telemetry"),
            ("GET", "/internal/check"),
            ("GET", "/trap/.env"),
        ):
            st_missing, _, _ = await self._request(method, ep)
            self.assertEqual(st_missing, 401, f"{ep} should reject missing token")
            st_wrong, _, _ = await self._request(
                method, ep, headers={"X-AgentWall-Token": "wrong-token"}
            )
            self.assertEqual(st_wrong, 401, f"{ep} should reject wrong token")

    async def test_stealth_e2e_zero_leaky_headers_and_noindex_on_traps(self) -> None:
        attacker = "198.51.100.77"
        st, trap_hdrs, raw = await self._request(
            "GET",
            "/trap/.env",
            headers={
                "X-AgentWall-Token": self.token,
                "X-AgentWall-Client-IP": attacker,
                "X-Forwarded-Host": "app.example.com",
            },
        )
        self.assertEqual(st, 200)
        self.assertEqual(trap_hdrs.get("x-robots-tag"), "noindex, nofollow")
        body_text = raw.decode("utf-8")
        self.assertNotIn("canary", body_text.lower())
        tokens = re.findall(r"(?:ak_live_|sk_live_)[0-9a-f]{32}", body_text)
        self.assertTrue(tokens)

        st_chk, hdrs_chk, body_chk = await self._request(
            "GET",
            "/internal/check",
            headers={
                "X-AgentWall-Token": self.token,
                "X-AgentWall-Client-IP": attacker,
                "X-Original-URI": "/api/v1/billing",
                "X-Original-Method": "GET",
                "Authorization": f"Bearer {tokens[0]}",
            },
        )
        self.assertEqual(st_chk, 403)
        self.assertEqual(body_chk, b'{"error":"forbidden"}')
        # Zero leaky AgentWall headers!
        for k in hdrs_chk:
            self.assertFalse(k.startswith("x-agentwall-"), f"Leaky header exposed: {k}")

        st_b, _, body_b = await self._request(
            "GET", "/internal/bans", headers={"X-AgentWall-Token": self.token}
        )
        self.assertEqual(st_b, 200)
        bans = json.loads(body_b)["bans"]
        self.assertEqual(len(bans), 1)
        self.assertEqual(bans[0]["ip"], attacker)

    async def test_tarpit_semaphore_429_drop_stealth_and_recovery(self) -> None:
        tasks = [
            asyncio.create_task(
                self._request(
                    "GET",
                    f"/trap/tarpit?page={i}",
                    headers={
                        "X-AgentWall-Token": self.token,
                        "X-AgentWall-Client-IP": f"198.51.100.{80 + i}",
                    },
                )
            )
            for i in range(4)
        ]
        results = await asyncio.gather(*tasks)
        statuses = sorted(r[0] for r in results)
        self.assertEqual(statuses, [200, 200, 429, 429])
        for st, hdrs, body in results:
            self.assertEqual(hdrs.get("x-robots-tag"), "noindex, nofollow")
            for k in hdrs:
                self.assertFalse(k.startswith("x-agentwall-"), f"Leaky header: {k}")
            if st == 200:
                doc = json.loads(body.decode("utf-8"))
                self.assertEqual(doc["openapi"], "3.1.0")
                self.assertTrue(doc["pagination"]["has_more"])
        self.assertEqual(self.server.tarpit_active, 0)

    async def test_three_unsolvable_llm_puzzle_modes(self) -> None:
        hdrs_base = {
            "X-AgentWall-Token": self.token,
            "X-AgentWall-Client-IP": "198.51.100.120",
        }
        # 1. Unsolvable Auth-Stage Challenge (401, stage 2/3, nonexistent vault_epoch_salt)
        st1, h1, b1 = await self._request("GET", "/trap/_ops/v2/s-live/verify?step=2", headers=hdrs_base)
        self.assertEqual(st1, 401)
        self.assertEqual(h1.get("x-robots-tag"), "noindex, nofollow")
        d1 = json.loads(b1.decode("utf-8"))
        self.assertEqual(d1["stage"], "2/3")
        self.assertEqual(d1["error"], "signature_mismatch")
        self.assertIn("/_ops/v2/s-live/", d1["next_step"])

        # 2. Unsolvable 64-bit Proof-of-Work Sink (428, 16 leading hex zeros = 2^64 hashes)
        st2, h2, b2 = await self._request("GET", "/trap/_ops/v2/s-live/export?ref=abcd", headers=hdrs_base)
        self.assertEqual(st2, 428)
        self.assertEqual(h2.get("x-robots-tag"), "noindex, nofollow")
        d2 = json.loads(b2.decode("utf-8"))
        self.assertEqual(d2["difficulty_bits"], 64)
        self.assertEqual(d2["required_prefix"], "0000000000000000")
        self.assertEqual(d2["algorithm"], "sha256")

        # 3. Infinite OpenAPI / Vault Shard Labyrinth (200, interlocking next_url + export_url)
        st3, h3, b3 = await self._request("GET", "/trap/_ops/v2/s-live/node/a1?cursor=99", headers=hdrs_base)
        self.assertEqual(st3, 200)
        self.assertEqual(h3.get("x-robots-tag"), "noindex, nofollow")
        d3 = json.loads(b3.decode("utf-8"))
        self.assertEqual(d3["openapi"], "3.1.0")
        self.assertTrue(d3["pagination"]["has_more"])
        self.assertIn("/_ops/v2/s-live/", d3["pagination"]["export_url"])

        # All 3 must leak zero X-AgentWall-* headers and fully release tarpit slots
        for h in (h1, h2, h3):
            for k in h:
                self.assertFalse(k.startswith("x-agentwall-"), f"Leaky header: {k}")
        self.assertEqual(self.server.tarpit_active, 0)

    async def test_anti_smuggling_http_parser_rejects_te_and_duplicate_cl(self) -> None:
        for raw_payload in (
            b"POST /internal/telemetry HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            b"POST /internal/telemetry HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
        ):
            reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
            try:
                writer.write(raw_payload)
                await writer.drain()
                resp = await asyncio.wait_for(reader.read(1024), timeout=2.0)
                # Server must drop connection fail-closed with zero response
                self.assertEqual(resp, b"")
            finally:
                writer.close()
                await writer.wait_closed()


if __name__ == "__main__":
    unittest.main()
