import assert from "node:assert/strict";
import test from "node:test";
import { parseProviderDeepLinkPayload, parseProviderManifestPayload } from "@ccr/core/contracts/deep-link.ts";
import { testProviderAccountConnector } from "@ccr/core/providers/account-service.ts";

const origin = "https://ledger.example";
const reader = "mock-reader";
const tokenPayload = {
  unit: "tokens", status: "warning", message: "Last successful update: yesterday.",
  balance: { remaining: 750_000, total: 1_000_000, used: 250_000 },
  resetAt: "2026-12-27T16:00:00.000Z"
};
const connector = {
  type: "http-json", auth: "usage-ledger", method: "GET", endpoint: origin + "/usage/a6api",
  headers: { Authorization: "mock-inference", Cookie: "mock-session" },
  mapping: {
    status: "$.status", message: "$.message",
    meters: [{ id: "daily", kind: "tokens", label: "Free tokens", unit: "$.unit", window: "daily",
      remaining: "$.balance.remaining", limit: "$.balance.total", used: "$.balance.used", resetAt: "$.resetAt" }]
  }
};

function setup(t, fetch) {
  const before = globalThis.fetch;
  const previousEnv = Object.fromEntries(["CCR_USAGE_LEDGER_ORIGIN", "CCR_USAGE_LEDGER_READ_TOKEN"].map(key => [key, process.env[key]]));
  globalThis.fetch = fetch;
  process.env.CCR_USAGE_LEDGER_ORIGIN = origin;
  process.env.CCR_USAGE_LEDGER_READ_TOKEN = reader;
  t.after(() => {
    globalThis.fetch = before;
    for (const [key, value] of Object.entries(previousEnv)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  });
}

function run(overrides = {}) {
  return testProviderAccountConnector({ providerName: "Mock provider", apiKey: "mock-inference",
    baseUrl: "https://inference.example/v1", connector: { ...connector, ...overrides } });
}

test("maps a token quota and warning without sending provider auth to the Worker", async t => {
  setup(t, async (url, init) => {
    assert.equal(String(url), connector.endpoint);
    assert.deepEqual(init.headers, { accept: "application/json", "x-ledger-token": reader });
    assert.equal(init.redirect, "error");
    assert.ok(init.signal instanceof AbortSignal);
    assert.equal(init.body, undefined);
    return Response.json(tokenPayload);
  });
  const result = await run();
  assert.equal(result.status, "warning");
  assert.equal(result.message, tokenPayload.message);
  assert.equal(result.meters.length, 1);
  assert.equal(result.meters[0].unit, "tokens");
  assert.equal(result.meters[0].remaining, 750_000);
  assert.equal(result.meters[0].limit, 1_000_000);
  assert.equal(result.meters[0].used, 250_000);
  assert.equal(result.meters[0].resetAt, tokenPayload.resetAt);
  assert.doesNotMatch(JSON.stringify(result), /mock-reader|mock-inference/);
});

test("maps a USD wallet without inventing missing amounts", async t => {
  setup(t, async () => Response.json({ unit: "USD", balance: { remaining: 0 } }));
  const result = await run({ endpoint: origin + "/usage/apimaster" });
  assert.equal(result.meters[0].unit, "USD");
  assert.equal(result.meters[0].remaining, 0);
  assert.equal(result.meters[0].used, undefined);
  assert.equal(result.meters[0].limit, undefined);
});

test("rejects off-origin and malformed endpoints and requests before fetching", async t => {
  let attempts = 0;
  setup(t, async () => { attempts++; });
  for (const endpoint of ["https://other.example/usage", "http://ledger.example/usage", "https://user@ledger.example/usage",
    origin + "/other", "/usage", origin + "/usage/my_provider", origin + "/usage?query=x", origin + "/usage#anchor"]) {
    await assert.rejects(run({ endpoint }), /configured HTTPS ledger origin/);
  }
  await assert.rejects(run({ method: "POST", body: {} }), /GET without a body/);
  delete process.env.CCR_USAGE_LEDGER_READ_TOKEN;
  await assert.rejects(run(), /reader is not configured/);
  assert.equal(attempts, 0);
});

test("does not expose errors from the network or raw upstream bodies", async t => {
  setup(t, async () => { throw new Error("sensitive credentials"); });
  const expectSafeError = { message: "Usage ledger request failed or returned an invalid response." };
  await assert.rejects(run(), expectSafeError);
  for (const response of [
    new Response("sensitive credentials", { status: 503 }),
    new Response(JSON.stringify(tokenPayload), { headers: { "content-type": "text/plain" } }),
    Response.json([tokenPayload]),
    Response.json({ text: "x".repeat(70_000) })
  ]) {
    globalThis.fetch = async () => response;
    await assert.rejects(run(), expectSafeError);
  }
});

test("requires local configuration instead of an imported provider manifest or deep link", () => {
  const payload = { base_url: "https://inference.example/v1", fetch_usage: true, models: ["test-model"], account: { connectors: [connector] } };
  const link = new URL("ccr://provider");
  link.searchParams.set("payload", JSON.stringify(payload));
  const failure = /Usage ledger authentication must be configured locally/;
  assert.throws(() => parseProviderManifestPayload(payload), failure);
  assert.throws(() => parseProviderDeepLinkPayload(link.href), failure);
});
