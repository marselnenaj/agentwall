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
            "https://[fec0::1]/sitelocal",
            "https://[64:ff9b::127.0.0.1]/nat64",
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

    def test_lure_prefix_rejects_root_and_injection(self) -> None:
        for bad in ("/", "//", "/bad\"quote/", "/../escape/"):
            with self.assertRaises(ValueError, msg=f"Should reject lure_prefix {bad}"):
                AgentWallConfig(db_path=":memory:", lure_prefix=bad).validate()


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
            canary_profile="all",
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

    def test_cross_site_img_subresource_does_not_ban_victim(self) -> None:
        victim = "198.51.100.145"
        res = self.engine.evaluate_request(
            ip=victim,
            method="GET",
            path="/_ops/v2/s-test99/token-exchange",
            headers={"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Dest": "image"},
        )
        self.assertFalse(res["banned"])
        self.assertTrue(res.get("blocked_only"))
        self.assertIsNone(self.engine.is_banned(victim))

        # Same lure via real API/navigation (not passive image) STILL bans 7 days!
        res_real = self.engine.evaluate_request(
            ip=victim,
            method="GET",
            path="/_ops/v2/s-test99/token-exchange",
            headers={"Sec-Fetch-Site": "none", "Sec-Fetch-Dest": "document"},
        )
        self.assertTrue(res_real["banned"])
        self.assertIsNotNone(self.engine.is_banned(victim))

    def test_overlapping_prefixes_verify_correctly(self) -> None:
        cfg_ov = AgentWallConfig(
            db_path=":memory:",
            hmac_secret=b"overlap-secret-32-bytes-minimum!",
            canary_prefix="ak_live_",
            canary_secondary_prefix="ak_live_v2_",
        )
        eng = AgentWallEngine(cfg_ov)
        try:
            t1 = eng.mint_canary_token("198.51.100.5", "ak_live_")
            t2 = eng.mint_canary_token("198.51.100.5", "ak_live_v2_")
            self.assertTrue(eng.verify_canary_token(t1))
            self.assertTrue(eng.verify_canary_token(t2))
        finally:
            eng.close()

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
        for protected in ("sshd", "ssh.service", "ssh.socket", "tailscaled", "auditd", "agentwall", "ufw", "wg-quick@wg0"):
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
        self.assertIn("AGENTWALL_LURE_PREFIX_PREVIOUS=/_ops/v2/s-old/", rotated)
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
        self.assertNotIn("AGENTWALL_LURE_PREFIX_PREVIOUS=", finalized)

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
            canary_profile="all",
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

    async def test_slow_post_trap_rejected_immediately_and_duplicate_header_cannot_mask_token(self) -> None:
        # 1. Slow-POST with Content-Length: 4096 and 0 body bytes sent -> immediate 413 without hanging!
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        try:
            writer.write(
                f"POST /trap/.env HTTP/1.1\r\nHost: 127.0.0.1\r\nX-AgentWall-Token: {self.token}\r\n"
                "X-AgentWall-Client-IP: 198.51.100.160\r\nContent-Length: 4096\r\n\r\n".encode("ascii")
            )
            await writer.drain()
            resp = await asyncio.wait_for(reader.read(4096), timeout=1.0)
            self.assertIn(b"413 Payload Too Large", resp)
        finally:
            writer.close()
            await writer.wait_closed()

        # 2. Strict client_ip_header ignores spoofed CF-Connecting-IP when X-AgentWall-Client-IP is absent
        st_sp, _, _ = await self._request(
            "GET",
            "/internal/check",
            headers={
                "X-AgentWall-Token": self.token,
                "CF-Connecting-IP": "198.51.100.161",
                "X-Original-URI": "/_ops/v2/s-live/export",
            },
        )
        self.assertEqual(st_sp, 200)
        self.assertIsNone(self.engine.is_banned("198.51.100.161"))

        # 3. Duplicate Authorization headers cannot mask a verified honeytoken
        tok = self.engine.mint_canary_token("198.51.100.162")
        reader2, writer2 = await asyncio.open_connection("127.0.0.1", self.port)
        try:
            writer2.write(
                f"GET /internal/check HTTP/1.1\r\nHost: 127.0.0.1\r\nX-AgentWall-Token: {self.token}\r\n"
                f"X-AgentWall-Client-IP: 198.51.100.162\r\nX-Original-URI: /api/v1/me\r\n"
                f"Authorization: Bearer {tok}\r\nAuthorization: Bearer benign_mask\r\n\r\n".encode("ascii")
            )
            await writer2.drain()
            resp2 = await asyncio.wait_for(reader2.read(4096), timeout=2.0)
            self.assertIn(b"403 Forbidden", resp2)
            self.assertIsNotNone(self.engine.is_banned("198.51.100.162"))
        finally:
            writer2.close()
            await writer2.wait_closed()

        # 4. Compact banlist endpoint returns [ip, expires_at] pairs
        st_c, _, body_c = await self._request(
            "GET", "/internal/bans?format=compact", headers={"X-AgentWall-Token": self.token}
        )
        self.assertEqual(st_c, 200)
        compact = json.loads(body_c)["bans"]
        self.assertTrue(any(isinstance(x, list) and x[0] == "198.51.100.162" for x in compact))

    async def test_anti_smuggling_http_parser_rejects_te_and_duplicate_cl(self) -> None:
        for raw_payload in (
            b"POST /internal/telemetry HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            b"POST /internal/telemetry HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}",
            b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nX-AgentWall-Client-IP : 1.2.3.4\r\n\r\n",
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

    async def test_round2_hardening_invariants(self) -> None:
        # 1. H-2: Repeated hits to the same 404 path stay O(1) bounded in RAM
        spammer = "198.51.100.210"
        for i in range(250):
            self.engine.evaluate_request(
                ip=spammer, method="GET", path="/same-missing-path", status=404, now=5000.0 + i * 0.01
            )
        win = self.engine._windows[spammer]
        self.assertEqual(len(win.error_paths), 1)
        self.assertEqual(len(win.slow_error_paths), 1)
        self.assertIsNone(self.engine.is_banned(spammer))

        # 2. H-3 & H-4: Cross-site GET/HEAD (iframe/empty/document) blocks 403 without banning,
        #    NEVER allows spoofed Sec-Fetch-Site to bypass POST/TRACE exploit detection!
        victim = "198.51.100.211"
        tok = self.engine.mint_canary_token("198.51.100.212")
        for dest in ("image", "iframe", "empty", "document"):
            res = self.engine.evaluate_request(
                ip=victim,
                method="GET",
                path=f"/?k={tok}",
                headers={"sec-fetch-site": "cross-site", "sec-fetch-dest": dest},
            )
            self.assertFalse(res["banned"])
            self.assertTrue(res.get("blocked_only"))
            self.assertIsNone(self.engine.is_banned(victim))

        # Cross-site GET exploit -> blocked_only 403 (NOT passed through 200 OK!)
        st_sqli, _, _ = await self._request(
            "GET",
            "/internal/check",
            headers={
                "X-AgentWall-Token": self.token,
                "X-AgentWall-Client-IP": victim,
                "X-Original-URI": "/search?q=1+union+select+1,2",
                "X-Original-Method": "GET",
                "Sec-Fetch-Site": "cross-site",
                "Sec-Fetch-Dest": "image",
            },
        )
        self.assertEqual(st_sqli, 403)
        self.assertIsNone(self.engine.is_banned(victim))

        # Spoofed Sec-Fetch-Site on POST exploit MUST STILL score & ban!
        attacker_sqli = "198.51.100.213"
        for _ in range(3):
            self.engine.evaluate_request(
                ip=attacker_sqli,
                method="POST",
                path="/api/login?q=../../etc/passwd",
                headers={"sec-fetch-site": "cross-site", "sec-fetch-dest": "image"},
            )
        self.assertIsNotNone(self.engine.is_banned(attacker_sqli))

        # 3. M-1: 20 dummy tokens in query string CANNOT blind an Authorization honeytoken
        attacker_pad = "198.51.100.214"
        dummies = "&".join(f"d{i}=ak_live_{i:032x}" for i in range(20))
        res_pad = self.engine.evaluate_request(
            ip=attacker_pad,
            method="GET",
            path=f"/api/v1/items?{dummies}",
            headers={"authorization": f"Bearer {tok}"},
        )
        self.assertTrue(res_pad["banned"])

        # 4. L-3: HEAD on /trap/.env and /trap/tarpit returns ZERO body bytes (RFC 9110)
        for trap_path in ("/trap/.env", "/trap/tarpit"):
            st_h, _, body_h = await self._request(
                "HEAD",
                trap_path,
                headers={
                    "X-AgentWall-Token": self.token,
                    "X-AgentWall-Client-IP": "198.51.100.215",
                },
            )
            self.assertEqual(st_h, 200)
            self.assertEqual(body_h, b"")

        # 5. Round 3 H-1 & L-2: Auth-header honeytoken telemetry with sec_fetch_site=cross-site MUST STILL ban!
        attacker_cs = "198.51.100.216"
        st_tel, _, body_tel = await self._request(
            "POST",
            "/internal/telemetry",
            headers={"X-AgentWall-Token": self.token, "Content-Type": "application/json"},
            body=json.dumps({
                "ip": attacker_cs,
                "method": "GET",
                "path": "/api/v1/profile",
                "status": 403,
                "canary_token": tok,
                "canary_token_via_header": True,
                "sec_fetch_site": "cross-site",
                "sec_fetch_dest": "image",
            }).encode("utf-8"),
        )
        self.assertEqual(st_tel, 200)
        self.assertTrue(json.loads(body_tel)["banned"])
        self.assertIsNotNone(self.engine.is_banned(attacker_cs))

        # Protected link-local / unspecified IPs in daemon.py
        for prot in ("169.254.169.254", "0.0.0.0", "::"):
            self.assertTrue(is_protected_ip(prot))

    def test_hkdf_domain_separation_blinded_ct_compare_and_process_hardening(self):
        from agentwall.daemon import _ct_secret_equal, _hkdf_sha256, harden_process_crypto

        master = b"test-master-secret-32-bytes-0000"
        k1 = _hkdf_sha256(master, b"agentwall:v3:canary-salt")
        k2 = _hkdf_sha256(master, b"agentwall:v3:token-db")
        k3 = _hkdf_sha256(master, b"agentwall:v3:threshold-jitter")
        self.assertEqual(len(k1), 32)
        self.assertEqual(len({k1, k2, k3, master}), 4)

        blind = b"blinding-key-32-bytes-0123456789"
        self.assertTrue(_ct_secret_equal(b"secret-token-abc", b"secret-token-abc", blind))
        self.assertFalse(_ct_secret_equal(b"secret-token-abc", b"secret-token-abd", blind))
        self.assertFalse(_ct_secret_equal(b"short", b"much-longer-secret-token", blind))
        self.assertFalse(_ct_secret_equal(b"", b"nonempty", blind))

        res = harden_process_crypto()
        self.assertIn("non_dumpable", res)
        self.assertIn("ssbd", res)
        self.assertIn("indirect_branch", res)
        import os as _os, sys as _sys
        if _os.name == "posix" and _sys.platform == "linux":
            self.assertTrue(res["non_dumpable"])

    async def test_anti_honeypot_sparse_profile_and_canary_sweep_live(self) -> None:
        # Invalid canary_profile must fail validation cleanly
        with self.assertRaises(ValueError):
            AgentWallConfig(db_path=":memory:", canary_profile="nonexistent").validate()

        sparse_cfg = AgentWallConfig(
            host="127.0.0.1",
            port=0,
            db_path=":memory:",
            hmac_secret=b"sparse-profile-hmac-secret-32b!!",
            internal_token="sparse-tok-123",
            require_trap_token=True,
            canary_profile="node",
        )
        sparse_eng = AgentWallEngine(sparse_cfg, alerts=self.alerts)
        sparse_srv = AgentWallServer(sparse_eng)
        await sparse_srv.start()
        try:
            async def req(path: str, ip: str, ua: str = "Mozilla/5.0") -> tuple[int, dict[str, str], bytes]:
                def _call() -> tuple[int, dict[str, str], bytes]:
                    conn = http.client.HTTPConnection("127.0.0.1", sparse_srv.bound_port, timeout=5)
                    try:
                        conn.request(
                            "GET",
                            path,
                            headers={
                                "X-AgentWall-Token": "sparse-tok-123",
                                "X-AgentWall-Client-IP": ip,
                                "X-Forwarded-Host": "api.example.com",
                                "User-Agent": ua,
                            },
                        )
                        r = conn.getresponse()
                        return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read()
                    finally:
                        conn.close()
                return await asyncio.to_thread(_call)

            ip = "198.51.100.180"
            # Under 'node' profile, /.env is active (200) while /.git/config, /backup.sql, /wp-login.php return 404
            st_env, h_env, b_env = await req("/trap/.env", ip)
            self.assertEqual(st_env, 200)
            self.assertEqual(h_env.get("x-robots-tag"), "noindex, nofollow")
            self.assertIn(b"SERVICE_API_KEY=", b_env)

            st_git, h_git, b_git = await req("/trap/.git/config", ip)
            self.assertEqual(st_git, 404)
            self.assertNotIn("x-robots-tag", h_git)
            self.assertEqual(b_git, b"Not Found\n")

            st_sql, _, _ = await req("/trap/backup.sql", ip)
            self.assertEqual(st_sql, 404)

            # 4th distinct dead canary path completes behavioral_canary_sweep -> bans IP!
            st_wp, _, _ = await req("/trap/wp-login.php", ip)
            self.assertEqual(st_wp, 404)
            ban = sparse_eng.is_banned(ip)
            self.assertIsNotNone(ban)
            assert ban is not None
            self.assertEqual(ban["rule"], "behavioral_canary_sweep")

            # Once banned, even hitting active /trap/.env returns stealth 403 without minting fresh tokens
            st_after, _, b_after = await req("/trap/.env", ip)
            self.assertEqual(st_after, 403)
            self.assertEqual(b_after, b'{"error":"forbidden"}')
        finally:
            await sparse_srv.stop()
            sparse_eng.close()

    async def test_multi_stage_agent_ua_header_injection_host_fanout_and_selftest(self) -> None:
        from agentwall.selftest import run_selftest

        # 1. Built-in adversarial & false-positive regression lab must pass 100%
        lab = run_selftest()
        self.assertTrue(lab["ok"], f"Self-test failures: {[s for s in lab['scenarios'] if not s['passed']]}")
        self.assertGreaterEqual(lab["total"], 14)

        # 2. Telemetry endpoint forwards user_agent & host to trigger multi-stage & agent UA rules
        ip_ua = "198.51.100.181"
        st_t, _, body_t = await self._request(
            "POST",
            "/internal/telemetry",
            headers={"X-AgentWall-Token": self.token, "Content-Type": "application/json"},
            body=json.dumps({
                "events": [
                    {"ip": ip_ua, "method": "GET", "path": "/a", "status": 404, "user_agent": "Nuclei/3.3", "host": "a.example.com"},
                    {"ip": ip_ua, "method": "GET", "path": "/b", "status": 404, "user_agent": "Nuclei/3.3", "host": "a.example.com"},
                    {"ip": ip_ua, "method": "GET", "path": "/c", "status": 404, "user_agent": "Nuclei/3.3", "host": "a.example.com"},
                ]
            }).encode("utf-8"),
        )
        self.assertEqual(st_t, 200)
        parsed = json.loads(body_t)
        self.assertTrue(parsed["results"][-1]["banned"])
        self.assertEqual(parsed["results"][-1]["rule"], "behavioral_multi_stage")
        self.assertIn("kill_chain:agent_ua+active_probe", parsed["results"][-1]["signals"])

        # Exclusive ARTEX worker UA (norma/0.4) hitting 3 times triggers agent_ua_burst directly
        ip_norma = "198.51.100.185"
        st_n, _, body_n = await self._request(
            "POST",
            "/internal/telemetry",
            headers={"X-AgentWall-Token": self.token, "Content-Type": "application/json"},
            body=json.dumps({
                "events": [
                    {"ip": ip_norma, "method": "GET", "path": "/p1", "status": 404, "user_agent": "norma/0.4"},
                    {"ip": ip_norma, "method": "GET", "path": "/p2", "status": 404, "user_agent": "norma/0.4"},
                    {"ip": ip_norma, "method": "GET", "path": "/p3", "status": 404, "user_agent": "norma/0.4"},
                ]
            }).encode("utf-8"),
        )
        self.assertEqual(st_n, 200)
        parsed_n = json.loads(body_n)
        self.assertTrue(parsed_n["results"][-1]["banned"])
        self.assertEqual(parsed_n["results"][-1]["rule"], "agent_ua_burst")
        self.assertIn("ua:norma/", parsed_n["results"][-1]["signals"])

        # 3. Strict agent UA mode bans offensive scanner on 1st request
        strict_eng = AgentWallEngine(
            AgentWallConfig(db_path=":memory:", hmac_secret=b"strict-ua-secret-32-bytes-ok!!!!", strict_agent_ua_ban=True)
        )
        try:
            r_sc = strict_eng.evaluate_request(
                ip="198.51.100.182",
                path="/",
                headers={"User-Agent": "Nuclei - Open-source project"},
            )
            self.assertTrue(r_sc["banned"])
            self.assertEqual(r_sc["rule"], "agent_ua_signature")
            self.assertIn("ua:nuclei", r_sc["signals"])
            # Benign browser still allowed in strict mode
            r_ok = strict_eng.evaluate_request(
                ip="198.51.100.183",
                path="/",
                headers={"User-Agent": "Mozilla/5.0 Chrome/131.0"},
            )
            self.assertFalse(r_ok["banned"])
        finally:
            strict_eng.close()

        # 4. Header-borne cloud IMDS SSRF & SSTI probes score and ban cleanly
        ip_hdr = "198.51.100.184"
        r1 = self.engine.evaluate_request(
            ip=ip_hdr,
            path="/api/v1/fetch",
            headers={"X-Api-Version": "http://169.254.169.254/latest/meta-data/"},
        )
        self.assertFalse(r1["banned"])
        self.assertTrue(r1.get("blocked_only"))
        r2 = self.engine.evaluate_request(
            ip=ip_hdr,
            path="/api/v1/fetch",
            headers={"User-Agent": "{{7*7}}"},
        )
        self.assertTrue(r2["banned"])
        self.assertEqual(r2["rule"], "behavioral_exploit_score")
        self.assertTrue(any(s.startswith("hdr:") for s in r2["signals"]))

    async def test_v031_hardening_and_regression_invariants(self) -> None:
        import base64
        from agentwall.daemon import parse_extra_paths

        # 1. Default canary_profile is sparse; trailing slashes in extra paths normalize cleanly
        self.assertEqual(AgentWallConfig(db_path=":memory:").canary_profile, "sparse")
        self.assertEqual(parse_extra_paths("/secret/admin/, //ops/internal/"), frozenset({"/secret/admin", "/ops/internal"}))

        # 2. Per-header token budget + Basic-Auth + URL-encoded token verification
        tok = self.engine.mint_canary_token("198.51.100.230")
        dummies = " ".join(f"ak_live_{i:032x}" for i in range(20))
        r_hdr = self.engine.evaluate_request(
            ip="198.51.100.231",
            path="/api/v1/data",
            headers={"Proxy-Authorization": dummies, "X-API-Key": tok},
        )
        self.assertTrue(r_hdr["banned"])
        self.assertEqual(r_hdr["rule"], "honeytoken_reuse")

        b64_basic = base64.b64encode(f"deploy:{tok}".encode("utf-8")).decode("ascii")
        self.assertEqual(self.engine.find_verified_canary_tokens(f"Basic {b64_basic}"), [tok])
        self.assertEqual(self.engine.find_verified_canary_tokens(f"?k={tok.replace('_', '%5F')}"), [tok])

        # 3. Duplicate-header scanning catches masked User-Agent and header payloads
        r_dup = self.engine.evaluate_request(
            ip="198.51.100.232",
            path="/api/v1/items",
            headers={"user-agent": "Mozilla/5.0", "x-api-version": "1.0"},
            headers_multi={
                "user-agent": ["norma/0.4", "Mozilla/5.0"],
                "x-api-version": ["${jndi:ldap://example.invalid/a}", "1.0"],
            },
        )
        self.assertTrue(r_dup["banned"])
        self.assertEqual(r_dup["rule"], "behavioral_multi_stage")

        # 4. Active trap request that triggers a ban returns 403 and mints zero decoy tokens
        st_trap, _, body_trap = await self._request(
            "GET",
            "/trap/.env",
            headers={
                "X-AgentWall-Token": self.token,
                "X-AgentWall-Client-IP": "198.51.100.233",
                "User-Agent": "norma/0.4",
            },
        )
        self.assertEqual(st_trap, 403)
        self.assertNotIn(b"SERVICE_API_KEY=", body_trap)

        # 5. Distinct tokens minted across distinct paths in the same bundle
        _, _, b_env = self.engine.render_canary_decoy("198.51.100.234", "/.env", host="a.example.com")
        _, _, b_swg = self.engine.render_canary_decoy("198.51.100.234", "/swagger-internal.json", host="a.example.com")
        t_env = re.findall(r"ak_live_[0-9a-f]{32}", b_env)
        t_swg = re.findall(r"ak_live_[0-9a-f]{32}", b_swg)
        self.assertTrue(t_env and t_swg and t_env[0] != t_swg[0])

        # 6. Decoupled SPA 401s + benign query do not false-positive multi-stage; /favicon.ico excluded from host fanout
        spa_ip = "198.51.100.235"
        t0 = 1_700_200_000.0
        for i in range(6):
            r_spa = self.engine.evaluate_request(ip=spa_ip, path=f"/api/panel-{i}", status=401, now=t0 + i)
            self.assertFalse(r_spa["banned"])
        r_doc = self.engine.evaluate_request(ip=spa_ip, path="/docs?q=sleep(x)", status=200, now=t0 + 10)
        self.assertFalse(r_doc["banned"])

        nat_ip = "198.51.100.236"
        for i in range(15):
            r_fav = self.engine.evaluate_request(
                ip=nat_ip, path="/favicon.ico", status=404, headers={"Host": f"c{i}.example.com"}, now=t0 + i
            )
            self.assertFalse(r_fav["banned"])

        # 7. High-priority ban rule is preserved against lower-priority overwrites
        hp_ip = "198.51.100.237"
        self.engine.ban_ip(ip=hp_ip, rule="canary_lure_followed", reason="lure", duration_sec=86400, dispatch_alert=False)
        self.engine.ban_ip(ip=hp_ip, rule="behavioral_subnet_recon", reason="peer", duration_sec=3600, dispatch_alert=False)
        ban_rec = self.engine.is_banned(hp_ip)
        self.assertIsNotNone(ban_rec)
        assert ban_rec is not None
        self.assertEqual(ban_rec["rule"], "canary_lure_followed")

        # 8. Multi-segment audit rotation & cross-segment verification + corrupt tail quarantine
        rot_log_path = Path(self._tmpdir.name) / "rot_audit.jsonl"
        alog = HashChainedAuditLog(rot_log_path, max_bytes=4096, max_rotated=3)
        for i in range(60):
            alog.append({"event": "ban", "seq": i, "pad": "x" * 100})
        self.assertTrue(rot_log_path.with_name("rot_audit.jsonl.1").exists())
        ok_chain, _ = HashChainedAuditLog.verify_file(rot_log_path, verify_rotated_chain=True)
        self.assertTrue(ok_chain)

        corrupt_path = Path(self._tmpdir.name) / "corrupt_audit.jsonl"
        corrupt_path.write_text("{broken json\n", encoding="utf-8")
        alog_c = HashChainedAuditLog(corrupt_path)
        alog_c.append({"event": "fresh"})
        ok_fresh, cnt_fresh = HashChainedAuditLog.verify_file(corrupt_path)
        self.assertTrue(ok_fresh and cnt_fresh == 1)
        self.assertTrue(list(Path(self._tmpdir.name).glob("corrupt_audit.jsonl.corrupt.*")))

        # 9. Cloudflare expiry prune helper removes expired agentwall:*:exp=... items
        from agentwall.alerts import AlertDispatcher as _AD
        import unittest.mock as _mock

        disp = _AD(cf_api_token="tok", cf_account_id="acc123", cf_list_id="list456")
        calls: list[tuple[str, str]] = []

        def fake_http(url: str, *, method: str = "POST", data: bytes | None = None, **_: Any) -> tuple[int, bytes]:
            calls.append((method, url))
            if method == "GET":
                return 200, json.dumps({
                    "result": [
                        {"id": "item-old", "comment": "agentwall:behavioral_error_entropy:exp=1000"},
                        {"id": "item-keep", "comment": "agentwall:honeytoken_reuse:exp=9999999999"},
                    ],
                    "result_info": {},
                }).encode("utf-8")
            return 200, b'{"success":true}'

        with _mock.patch("agentwall.alerts._http_request", side_effect=fake_http):
            prune_res = disp.prune_expired_cloudflare_ips(now=2000.0)
        self.assertTrue(prune_res["ok"])
        self.assertEqual(prune_res["removed"], 1)
        self.assertEqual([m for m, _ in calls], ["GET", "DELETE"])


if __name__ == "__main__":
    unittest.main()
