import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import { describe, it, before, after } from "node:test";

import {
  AgentWallClient,
  detectVerifiedHoneytoken,
  isCanaryPath,
  isProtectedIp,
  normalizeIp,
  sanitizeTelemetryPath,
  validateAgentWallBaseUrl,
  verifyHoneytoken,
} from "../integrations/node/agentwall-client.mjs";

function mintTestToken(secret, prefix, salt) {
  const tag = crypto
    .createHmac("sha256", secret)
    .update(`v2:verify:${prefix}:${salt}`, "utf8")
    .digest("hex")
    .slice(0, 24);
  return `${prefix}${salt}${tag}`;
}

describe("AgentWall Node client (stealth HMAC)", () => {
  it("enforces strict loopback-only SSRF guard", () => {
    assert.equal(validateAgentWallBaseUrl("http://127.0.0.1:8899"), "http://127.0.0.1:8899");
    assert.equal(validateAgentWallBaseUrl("http://localhost:8899"), "http://localhost:8899");
    assert.equal(validateAgentWallBaseUrl("http://[::1]:8899"), "http://[::1]:8899");

    for (const bad of [
      "http://169.254.169.254/latest/meta-data",
      "https://evil.example.com",
      "http://127.evil.com:8899",
      "http://10.0.0.5:8899",
      "http://100.64.1.2:8899", // leak-guard:allow
      "file:///etc/passwd",
      "http://user:pass@127.0.0.1:8899",
    ]) {
      assert.throws(() => validateAgentWallBaseUrl(bad), /./, `Should reject ${bad}`);
      assert.throws(() => new AgentWallClient({ baseUrl: bad }));
    }
  });

  it("verifies stealth HMAC honeytokens with 0% FP on real keys sharing the exact same prefix", () => {
    const secret = "node-unit-test-hmac-secret-32-bytes";
    const minted = mintTestToken(secret, "ak_live_", "deadbeef");
    const realCustomerKey = "ak_live_" + "12345678".repeat(4);

    assert.equal(minted.includes("canary"), false);
    assert.equal(verifyHoneytoken(minted, { hmacSecret: secret }), true);
    assert.equal(verifyHoneytoken(realCustomerKey, { hmacSecret: secret }), false);

    assert.equal(
      detectVerifiedHoneytoken({
        url: "/api/test",
        headers: { authorization: `Bearer ${minted}` },
        hmacSecret: secret,
      }),
      minted
    );
    assert.equal(
      detectVerifiedHoneytoken({
        url: "/api/test",
        headers: { authorization: `Bearer ${realCustomerKey}` },
        hmacSecret: secret,
      }),
      null
    );

    assert.equal(isCanaryPath("/.env"), true);
    assert.equal(isCanaryPath("/_ops/v2/export?ref=1234"), true);
    assert.equal(isCanaryPath("/_custom/sync/x", { lurePrefix: "/_custom/sync/" }), true);
    assert.equal(isCanaryPath("/api/v1/users"), false);
    assert.equal(normalizeIp("::ffff:198.51.100.99"), "198.51.100.99");
    assert.equal(sanitizeTelemetryPath("/api/reset?token=supersecret&email=a@b.com"), "/api/reset");
  });

  describe("live loopback sync, middleware, and fail-open behavior", () => {
    let server;
    let baseUrl;
    const receivedTelemetry = [];
    const expectedToken = "node-test-token-123";
    const hmacSecret = "node-live-hmac-secret-32-bytes!!";

    before(async () => {
      server = http.createServer((req, res) => {
        if (req.headers["x-agentwall-token"] !== expectedToken) {
          res.statusCode = 401;
          res.end('{"error":"unauthorized"}');
          return;
        }
        if (req.method === "GET" && (req.url === "/internal/bans" || req.url === "/internal/bans?format=compact")) {
          const futureSec = Math.floor(Date.now() / 1000) + 3600;
          const pastSec = Math.floor(Date.now() / 1000) - 10;
          res.setHeader("Content-Type", "application/json");
          res.end(
            JSON.stringify({
              bans: [
                { ip: "198.51.100.99", expires_at: futureSec },
                { ip: "198.51.100.1", expires_at: pastSec },
              ],
            })
          );
          return;
        }
        if (req.method === "POST" && req.url === "/internal/telemetry") {
          let body = "";
          req.on("data", (c) => {
            body += c;
          });
          req.on("end", () => {
            const parsed = JSON.parse(body);
            if (Array.isArray(parsed.events)) {
              receivedTelemetry.push(...parsed.events);
            } else {
              receivedTelemetry.push(parsed);
            }
            res.setHeader("Content-Type", "application/json");
            res.end(
              JSON.stringify({
                banned: Boolean(parsed.canary_token),
                expires_at: Math.floor(Date.now() / 1000) + 604800,
              })
            );
          });
          return;
        }
        res.statusCode = 404;
        res.end("{}");
      });

      await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
      const { port } = server.address();
      baseUrl = `http://127.0.0.1:${port}`;
    });

    after(async () => {
      await new Promise((resolve) => server.close(resolve));
    });

    it("canonicalizes IPv4-mapped IPv6, allows real keys, and blocks verified honeytokens", async () => {
      const client = new AgentWallClient({ baseUrl, internalToken: expectedToken, hmacSecret });
      assert.equal(await client.syncBans(), true);
      assert.equal(client.isBanned("198.51.100.99"), true);
      assert.equal(client.isBanned("::ffff:198.51.100.99"), true);
      assert.equal(client.isBanned("198.51.100.1"), false);

      const mw = client.middleware({ getClientIp: (req) => req.clientIp });

      // 1. Real customer key with SAME ak_live_ prefix MUST pass through untouched!
      let realNext = false;
      const realKey = "ak_live_" + "abcdef01".repeat(4);
      mw(
        {
          clientIp: "203.0.113.12",
          method: "GET",
          url: "/api/orders",
          headers: { authorization: `Bearer ${realKey}` },
        },
        { statusCode: 200, setHeader() {}, on() {}, end() {} },
        () => {
          realNext = true;
        }
      );
      assert.equal(realNext, true);
      assert.equal(client.isBanned("203.0.113.12"), false);

      // 2. Cryptographically verified honeytoken receives immediate 403 & zero-PII telemetry
      const verifiedTok = mintTestToken(hmacSecret, "sk_live_", "cafebabe");
      const res2 = { statusCode: 200, setHeader() {}, on() {}, end() {} };
      mw(
        {
          clientIp: "::ffff:203.0.113.88",
          method: "GET",
          url: "/api/orders?email=victim@example.com",
          headers: {
            authorization: `Bearer ${verifiedTok}`,
            cookie: "session=secret-cookie",
          },
        },
        res2,
        () => {
          assert.fail("next() must not be called for verified honeytoken");
        }
      );
      assert.equal(res2.statusCode, 403);
      assert.equal(client.isBanned("203.0.113.88"), true);

      // 3. Reverse-proxy self-DoS immunity: honeytoken from 127.0.0.1 MUST NEVER ban 127.0.0.1!
      const res3 = { statusCode: 200, setHeader() {}, on() {}, end() {} };
      mw(
        {
          clientIp: "127.0.0.1",
          method: "GET",
          url: "/api/orders",
          headers: { authorization: `Bearer ${verifiedTok}` },
        },
        res3,
        () => assert.fail("next() must not be called")
      );
      assert.equal(res3.statusCode, 403);
      assert.equal(client.isBanned("127.0.0.1"), false);

      // 4. Cross-site GET with URL honeytoken returns 403 WITHOUT banning victim IP (anti-CSRF weaponization)
      const res4 = { statusCode: 200, setHeader() {}, on() {}, end() {} };
      mw(
        {
          clientIp: "203.0.113.91",
          method: "GET",
          url: `/pixel?k=${verifiedTok}`,
          headers: { "sec-fetch-site": "cross-site", "sec-fetch-dest": "image" },
        },
        res4,
        () => assert.fail("next() must not be called")
      );
      assert.equal(res4.statusCode, 403);
      assert.equal(client.isBanned("203.0.113.91"), false);

      // 5. Query-string dummy token flood (20 dummy tokens) CANNOT blind Authorization honeytoken
      const dummyQs = Array.from({ length: 20 }, (_, i) => `d${i}=ak_live_${String(i).padStart(32, "0")}`).join("&");
      const res5 = { statusCode: 200, setHeader() {}, on() {}, end() {} };
      mw(
        {
          clientIp: "2001:0DB8:0000::92",
          method: "GET",
          url: `/api/data?${dummyQs}`,
          headers: { authorization: `Bearer ${verifiedTok}` },
        },
        res5,
        () => assert.fail("next() must not be called")
      );
      assert.equal(res5.statusCode, 403);
      assert.equal(client.isBanned("2001:db8::92"), true);

      // 6. Round 3 M-2: Hex & expanded IPv4-mapped IPv6 normalize cleanly & stay protected!
      assert.equal(normalizeIp("::ffff:7f00:1"), "127.0.0.1");
      assert.equal(normalizeIp("0:0:0:0:0:ffff:127.0.0.1"), "127.0.0.1");
      assert.equal(normalizeIp("0:0:0:0:0:ffff:10.0.0.1"), "10.0.0.1");
      assert.equal(isProtectedIp("::ffff:7f00:1"), true);
      assert.equal(isProtectedIp("0:0:0:0:0:ffff:127.0.0.1"), true);
      assert.equal(isProtectedIp("0:0:0:0:0:ffff:10.0.0.1"), true);
      assert.equal(normalizeIp("0:0:0:0:0:ffff:203.0.113.5"), "203.0.113.5");

      // 7. Round 4 M-1: 4xx finish hook forwards sec-fetch-site/dest (zero PII) so cross-site <img> cannot ban
      let finishCb = null;
      const res6 = {
        statusCode: 404,
        setHeader() {},
        on(ev, cb) {
          if (ev === "finish") finishCb = cb;
        },
        end() {},
      };
      mw(
        {
          clientIp: "203.0.113.95",
          method: "GET",
          url: "/%2e%2e/etc/passwd",
          headers: {
            "sec-fetch-site": "cross-site",
            "sec-fetch-dest": "image",
            "user-agent": "artex-enrich/1.0",
            host: "api.example.com",
            cookie: "session=must-not-leak",
          },
        },
        res6,
        () => {}
      );
      if (finishCb) finishCb();
      await client.flushTelemetry();
      const ev6 = receivedTelemetry.find((t) => t.ip === "203.0.113.95");
      assert.ok(ev6);
      assert.equal(ev6.sec_fetch_site, "cross-site");
      assert.equal(ev6.sec_fetch_dest, "image");
      assert.equal(ev6.user_agent, "artex-enrich/1.0");
      assert.equal(ev6.host, "api.example.com");
      assert.equal(JSON.stringify(ev6).includes("must-not-leak"), false);

      await new Promise((r) => setTimeout(r, 50));
      const last = receivedTelemetry.find((t) => t.ip === "203.0.113.88");
      assert.ok(last);
      assert.equal(last.ip, "203.0.113.88");
      assert.equal(last.path, "/api/orders");
      assert.equal(last.canary_token, verifiedTok);
      assert.equal(JSON.stringify(last).includes("victim@example.com"), false);
      assert.equal(JSON.stringify(last).includes("secret-cookie"), false);

      // 8. Case-insensitive headers & per-header budget: dummies in Proxy-Authorization cannot mask X-Api-Key
      const dummyHdr = Array.from({ length: 20 }, (_, i) => `ak_live_${String(i).padStart(32, "0")}`).join(" ");
      assert.equal(
        detectVerifiedHoneytoken({
          url: "/api/data",
          headers: {
            "Proxy-Authorization": dummyHdr,
            "X-Api-Key": verifiedTok,
          },
          hmacSecret,
        }),
        verifiedTok
      );

      // 9. Cross-site simple POST (sendBeacon) with URL honeytoken returns 403 WITHOUT banning victim
      const resPostCs = { statusCode: 200, setHeader() {}, on() {}, end() {} };
      mw(
        {
          clientIp: "203.0.113.96",
          method: "POST",
          url: `/beacon?k=${verifiedTok}`,
          headers: {
            "sec-fetch-site": "cross-site",
            "sec-fetch-mode": "no-cors",
            "sec-fetch-dest": "empty",
            "content-type": "text/plain",
          },
        },
        resPostCs,
        () => assert.fail("next() must not be called")
      );
      assert.equal(resPostCs.statusCode, 403);
      assert.equal(client.isBanned("203.0.113.96"), false);
    });

    it("fails open cleanly when AgentWall daemon is unreachable", async () => {
      const deadClient = new AgentWallClient({
        baseUrl: "http://127.0.0.1:1",
        internalToken: "x",
        timeoutMs: 250,
      });
      assert.equal(await deadClient.syncBans(), false);
      const tel = await deadClient.reportTelemetry({
        ip: "203.0.113.10",
        method: "GET",
        url: "/missing",
        status: 404,
      });
      assert.equal(tel.failOpen, true);
      assert.equal(tel.banned, false);
    });
  });
});
