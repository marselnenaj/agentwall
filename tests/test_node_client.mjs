import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import { describe, it, before, after } from "node:test";

import {
  AgentWallClient,
  detectVerifiedHoneytoken,
  isCanaryPath,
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
        if (req.method === "GET" && req.url === "/internal/bans") {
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
            receivedTelemetry.push(parsed);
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

      await new Promise((r) => setTimeout(r, 50));
      const last = receivedTelemetry.at(-1);
      assert.equal(last.ip, "203.0.113.88");
      assert.equal(last.path, "/api/orders");
      assert.equal(last.canary_token, verifiedTok);
      assert.equal(JSON.stringify(last).includes("victim@example.com"), false);
      assert.equal(JSON.stringify(last).includes("secret-cookie"), false);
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
