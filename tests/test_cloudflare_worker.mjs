import assert from "node:assert/strict";
import { describe, it } from "node:test";

import worker, {
  getActiveDecoyPaths,
  mintStealthHoneytoken,
  normalizeMatchPath,
  verifyStealthHoneytoken,
} from "../integrations/cloudflare-worker/worker.mjs";

function makeMockKV() {
  const store = new Map();
  return {
    store,
    async get(k) {
      return store.get(k) ?? null;
    },
    async put(k, v) {
      store.set(k, v);
    },
  };
}

describe("AgentWall Cloudflare Worker (zero-VPS edge edition)", () => {
  const secret = "cf-worker-test-hmac-secret-32-bytes!!";
  const prefix = "ak_live_";
  const lurePrefix = "/_ops/v2/s-edge/";

  it("mints & verifies stealth HMAC tokens with 0% FP on real keys and normalizes path bypasses", async () => {
    const tok = await mintStealthHoneytoken(secret, "198.51.100.50", prefix);
    assert.equal(tok.includes("canary"), false);
    assert.equal(await verifyStealthHoneytoken(secret, tok, prefix), true);

    const realKey = "ak_live_" + "deadbeef".repeat(4);
    assert.equal(await verifyStealthHoneytoken(secret, realKey, prefix), false);

    assert.equal(normalizeMatchPath("//.ENV"), "/.env");
    assert.equal(normalizeMatchPath("/%2eenv"), "/.env");
  });

  it("serves stealth decoys, bans honeytoken reuse in KV, and serves unsolvable puzzles on lure", async () => {
    const kv = makeMockKV();
    const env = {
      AGENTWALL_HMAC_SECRET: secret,
      AGENTWALL_CANARY_PREFIX: prefix,
      AGENTWALL_CANARY_PROFILE: "all",
      AGENTWALL_LURE_PREFIX: lurePrefix,
      AGENTWALL_BANS: kv,
    };
    const pending = [];
    const ctx = { waitUntil: (p) => pending.push(p) };

    // 1. /.env decoy returns realistic stealth key with zero "canary" word
    const rEnv = await worker.fetch(
      new Request("https://app.example.com//.ENV", {
        headers: { "cf-connecting-ip": "198.51.100.55" },
      }),
      env,
      ctx
    );
    assert.equal(rEnv.status, 200);
    assert.equal(rEnv.headers.get("x-robots-tag"), "noindex, nofollow");
    const envText = await rEnv.text();
    assert.equal(envText.toLowerCase().includes("canary"), false);
    const match = envText.match(/ak_live_[0-9a-f]{32}/);
    assert.ok(match);

    // 2. Reusing minted honeytoken returns instant 403 and persists KV edge ban
    const rReuse = await worker.fetch(
      new Request("https://app.example.com/api/v1/users", {
        headers: {
          "cf-connecting-ip": "198.51.100.55",
          authorization: `Bearer ${match[0]}`,
        },
      }),
      env,
      ctx
    );
    assert.equal(rReuse.status, 403);
    await Promise.all(pending);
    assert.equal(kv.store.get("ban:198.51.100.55"), "honeytoken_reuse");

    // 3. Subsequent normal request from banned IP gets 403 straight from KV
    const rBanned = await worker.fetch(
      new Request("https://app.example.com/pricing", {
        headers: { "cf-connecting-ip": "198.51.100.55" },
      }),
      env,
      ctx
    );
    assert.equal(rBanned.status, 403);

    // 4. Following lure export URL returns unsolvable 64-bit PoW gate (428)
    const rPow = await worker.fetch(
      new Request(`https://app.example.com${lurePrefix}export?ref=1234`, {
        headers: { "cf-connecting-ip": "203.0.113.70" },
      }),
      env,
      ctx
    );
    assert.equal(rPow.status, 428);
    const powDoc = await rPow.json();
    assert.equal(powDoc.difficulty_bits, 64);
    assert.equal(powDoc.required_prefix, "0000000000000000");

    // 5. Following lure verify URL returns unsolvable stage 2/3 auth challenge (401)
    const rAuth = await worker.fetch(
      new Request(`https://app.example.com${lurePrefix}verify?step=2`, {
        headers: { "cf-connecting-ip": "203.0.113.71" },
      }),
      env,
      ctx
    );
    assert.equal(rAuth.status, 401);
    const authDoc = await rAuth.json();
    assert.equal(authDoc.stage, "2/3");

    // 6. Cross-site <img>/<iframe>/fetch(no-cors) pointing to lure URL returns 403 WITHOUT banning victim IP in KV!
    for (const dest of ["image", "iframe", "empty", "document"]) {
      const rCross = await worker.fetch(
        new Request(`https://app.example.com${lurePrefix}verify?step=2`, {
          headers: {
            "cf-connecting-ip": "203.0.113.99",
            "sec-fetch-site": "cross-site",
            "sec-fetch-dest": dest,
          },
        }),
        env,
        ctx
      );
      assert.equal(rCross.status, 403);
    }
    await Promise.all(pending);
    assert.equal(kv.store.get("ban:203.0.113.99"), undefined);

    // 7. Anti-honeypot-detection stack profiles return 200 ONLY on active decoys and realistic 404 on others
    const nodeEnv = { ...env, AGENTWALL_CANARY_PROFILE: "node" };
    const rNodeEnv = await worker.fetch(
      new Request("https://app.example.com/.env", { headers: { "cf-connecting-ip": "203.0.113.101" } }),
      nodeEnv,
      ctx
    );
    assert.equal(rNodeEnv.status, 200);
    const rNodeGit = await worker.fetch(
      new Request("https://app.example.com/.git/config", { headers: { "cf-connecting-ip": "203.0.113.101" } }),
      nodeEnv,
      ctx
    );
    assert.equal(rNodeGit.status, 404);
    const rNodeSql = await worker.fetch(
      new Request("https://app.example.com/backup.sql", { headers: { "cf-connecting-ip": "203.0.113.101" } }),
      nodeEnv,
      ctx
    );
    assert.equal(rNodeSql.status, 404);

    // Sparse mode selects exactly one consistent bundle per host
    const sparseEnv = { ...env, AGENTWALL_CANARY_PROFILE: "sparse" };
    let activeCount = 0;
    for (const p of ["/.env", "/.git/config", "/backup.sql"]) {
      const r = await worker.fetch(
        new Request(`https://app.example.com${p}`, { headers: { "cf-connecting-ip": "203.0.113.102" } }),
        sparseEnv,
        ctx
      );
      if (r.status === 200) activeCount += 1;
      else assert.equal(r.status, 404);
    }
    assert.ok(activeCount <= 1, `Sparse mode must expose at most 1 sensitive artifact family, got ${activeCount}`);

    // 8. Secondary prefix detection + per-header budget + cross-site simple POST protection
    const secPrefix = "sk_" + "live_";
    const secTok = await mintStealthHoneytoken(secret, "203.0.113.105", secPrefix);
    const dummyHdr = Array.from({ length: 20 }, (_, i) => `ak_live_${String(i).padStart(32, "0")}`).join(" ");
    const rSec = await worker.fetch(
      new Request("https://app.example.com/api/v1/billing", {
        headers: {
          "cf-connecting-ip": "203.0.113.105",
          "proxy-authorization": dummyHdr,
          "x-api-key": secTok,
        },
      }),
      sparseEnv,
      ctx
    );
    assert.equal(rSec.status, 403);
    await Promise.all(pending);
    assert.equal(kv.store.get("ban:203.0.113.105"), "honeytoken_reuse");

    const rPostCs = await worker.fetch(
      new Request(`https://app.example.com/?k=${secTok}`, {
        method: "POST",
        headers: {
          "cf-connecting-ip": "203.0.113.106",
          "sec-fetch-site": "cross-site",
          "sec-fetch-mode": "no-cors",
          "sec-fetch-dest": "empty",
          "content-type": "text/plain",
        },
      }),
      sparseEnv,
      ctx
    );
    assert.equal(rPostCs.status, 403);
    await Promise.all(pending);
    assert.equal(kv.store.get("ban:203.0.113.106"), undefined);

    // 9. Swagger decoy emits OpenAPI 3.1.0 schema and default profile is sparse
    const defActive = await getActiveDecoyPaths(secret, undefined, "app.example.com:8443");
    const strippedActive = await getActiveDecoyPaths(secret, "sparse", "app.example.com");
    assert.deepEqual([...defActive].sort(), [...strippedActive].sort());
    const rSwg = await worker.fetch(
      new Request("https://app.example.com/swagger-internal.json", {
        headers: { "cf-connecting-ip": "203.0.113.107" },
      }),
      env,
      ctx
    );
    assert.equal(rSwg.status, 200);
    const swgDoc = await rSwg.json();
    assert.equal(swgDoc.openapi, "3.1.0");
  });
});
