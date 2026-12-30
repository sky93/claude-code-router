import assert from "node:assert/strict";
import { createServer } from "node:http";
import test from "node:test";
import { createDefaultAppConfig } from "@ccr/core/config/default-config.ts";
import { GatewayHttpRequestHandler } from "@ccr/core/gateway/http/request-handler.ts";
import { GatewayRequestPipeline } from "@ccr/core/gateway/request/pipeline.ts";
import { ClaudeCodeRouterPlugin } from "@ccr/core/gateway/claude-code-router-plugin.ts";
import { profileApiKeyId } from "@ccr/core/profiles/api-key.ts";
import { waitForTcpListener } from "../../support/loopback-listener.mjs";

test("gateway HTTP model discovery and request access honor profile model allowlists", async (t) => {
  const oldDesktopGatewayUrl = process.env.CCR_DESKTOP_BOOTSTRAP_GATEWAY_URL;
  process.env.CCR_DESKTOP_BOOTSTRAP_GATEWAY_URL = "https://gateway.example.test";
  t.after(() => {
    if (oldDesktopGatewayUrl === undefined) delete process.env.CCR_DESKTOP_BOOTSTRAP_GATEWAY_URL;
    else process.env.CCR_DESKTOP_BOOTSTRAP_GATEWAY_URL = oldDesktopGatewayUrl;
  });
  const config = createProfileAllowlistHttpTestConfig();
  const plugin = new ClaudeCodeRouterPlugin(config);
  const runtimeConfigRevision = "a".repeat(64);
  const runtimeConfigReloads = [];
  const status = {
    coreEndpoint: "http://127.0.0.1:1",
    endpoint: "http://127.0.0.1:0",
    state: "running"
  };
  const pipeline = new GatewayRequestPipeline({
    getBrowserWebSearchMcpIntegration: () => undefined,
    getConfig: () => config,
    getCoreAuthToken: () => "test-core-token",
    getPlugin: () => plugin,
    getStatus: () => status
  });
  const handler = new GatewayHttpRequestHandler({
    getBrowserAutomationMcpIntegration: () => undefined,
    getConfig: () => config,
    getPlugin: () => plugin,
    getRuntimeConfigControlStatus: () => ({ revision: runtimeConfigRevision }),
    getStatus: () => status,
    handleBillingUsageSync: unsupportedHandler,
    handleRawTraceSync: unsupportedHandler,
    proxyRequest: (request, response, path, apiKey) => pipeline.proxyRequest(request, response, path, apiKey),
    requestRuntimeConfigReload: (expectedRevision, forceRestart) => {
      runtimeConfigReloads.push({ expectedRevision, forceRestart });
    },
    replayContextArchive: async () => ({ ok: false, statusCode: 404, message: "not configured" }),
    dispatchGuardrailReview: unsupportedHandler
  });
  const server = createServer((request, response) => {
    void handler.handleRequest(request, response).catch((error) => {
      if (!response.headersSent) {
        response.writeHead(502, { "content-type": "application/json" });
      }
      response.end(JSON.stringify({ error: { message: String(error?.message ?? error) } }));
    });
  });

  try {
    try {
      await listen(server);
    } catch (error) {
      if (isLocalListenUnavailable(error)) {
        t.skip(`Local HTTP listen is unavailable: ${formatError(error)}`);
        return;
      }
      throw error;
    }
    await waitForTcpListener(server);
    const endpoint = `http://127.0.0.1:${serverPort(server)}`;
    status.endpoint = endpoint;

    const runtimeConfigStatus = await fetchJson(`${endpoint}/__ccr/runtime/config`, {
      headers: authHeaders("gateway-key")
    });
    assert.equal(runtimeConfigStatus.revision, runtimeConfigRevision);
    assert.equal(runtimeConfigStatus.state, "running");

    const deniedRuntimeConfigStatus = await fetch(`${endpoint}/__ccr/runtime/config`, {
      headers: authHeaders("profile-alpha-key")
    });
    assert.equal(deniedRuntimeConfigStatus.status, 403);

    const runtimeConfigReload = await fetch(`${endpoint}/__ccr/runtime/config`, {
      body: JSON.stringify({ configRevision: runtimeConfigRevision, forceRestart: true }),
      headers: {
        ...authHeaders("gateway-key"),
        "content-type": "application/json"
      },
      method: "POST"
    });
    assert.equal(runtimeConfigReload.status, 202, await runtimeConfigReload.text());
    await new Promise((resolve) => setImmediate(resolve));
    assert.deepEqual(runtimeConfigReloads, [{ expectedRevision: runtimeConfigRevision, forceRestart: true }]);

    const alphaModels = await fetchJson(`${endpoint}/v1/models`, {
      headers: authHeaders("profile-alpha-key")
    });
    assert.deepEqual(alphaModels.data.map((model) => model.id), ["Provider/alpha"]);

    const betaModels = await fetchJson(`${endpoint}/v1/models`, {
      headers: authHeaders("profile-beta-key")
    });
    assert.deepEqual(betaModels.data.map((model) => model.id), ["Provider/beta"]);

    const gatewayModels = await fetchJson(`${endpoint}/v1/models`, {
      headers: authHeaders("gateway-key")
    });
    assert.deepEqual(gatewayModels.data.map((model) => model.id), ["Provider/alpha", "Provider/beta", "Provider/gamma"]);

    const claudeModels = await fetchJson(`${endpoint}/v1/models`, {
      headers: {
        ...authHeaders("profile-alpha-key"),
        "user-agent": "claude-cli/1.0"
      }
    });
    assert.deepEqual(claudeModels.data.map((model) => model.display_name), ["Provider/Alpha"]);

    const claudeAppModels = await fetchJson(`${endpoint}/v1/models`, {
      headers: authHeaders("profile-alpha-claude-app-key")
    });
    const alphaClaudeAppRouteId = claudeAppModels.data[0]?.id;
    assert.equal(claudeAppModels.data.length, 1);
    assert.equal(typeof alphaClaudeAppRouteId, "string");
    assert.notEqual(alphaClaudeAppRouteId, "Provider/alpha");

    const bootstrap = await fetchJson(`${endpoint}/api/claude_cli/bootstrap`, {
      headers: authHeaders("profile-alpha-key")
    });
    assert.deepEqual(bootstrap.additional_model_options.map((model) => model.display_name), ["Provider/Alpha"]);
    assert.deepEqual(Object.values(bootstrap.auto_compact_windows), []);

    const desktopUrl = `${endpoint}/api/ccr/desktop/bootstrap`;
    const anonymous = await fetch(`${desktopUrl}?api_key=profile-alpha-key`);
    assert.equal(anonymous.status, 401);
    assert.equal(anonymous.headers.get("cache-control"), "no-store");
    for (const token of ["gateway-key", "profile-beta-key"]) {
      assert.equal((await fetch(desktopUrl, { headers: authHeaders(token) })).status, 403);
    }
    const desktop = await fetch(desktopUrl, { headers: authHeaders("profile-alpha-key") });
    assert.equal(desktop.status, 200);
    assert.equal(desktop.headers.get("cache-control"), "no-store");
    const desktopBody = await desktop.json();
    assert.equal(desktopBody.inferenceGatewayApiKey, "profile-alpha-key");
    assert.deepEqual(desktopBody.inferenceModels.map((model) => model.name), [alphaClaudeAppRouteId]);
    assert.equal((await fetch(desktopUrl, { method: "POST" })).status, 405);

    const denied = await fetch(`${endpoint}/v1/messages`, {
      body: JSON.stringify({
        max_tokens: 8,
        messages: [{ role: "user", content: "hello" }],
        model: "Provider/beta"
      }),
      headers: {
        ...authHeaders("profile-alpha-key"),
        "content-type": "application/json"
      },
      method: "POST"
    });
    const deniedBody = await denied.json();
    assert.equal(denied.status, 403);
    assert.equal(deniedBody.error.code, "profile_model_not_allowed");

    const limitedDenied = await fetch(`${endpoint}/v1/messages`, {
      body: JSON.stringify({
        max_tokens: 8,
        messages: [{ role: "user", content: "hello" }],
        model: "Provider/beta"
      }),
      headers: {
        ...authHeaders("profile-alpha-limited-key"),
        "content-type": "application/json"
      },
      method: "POST"
    });
    const limitedDeniedBody = await limitedDenied.json();
    assert.equal(limitedDenied.status, 403);
    assert.equal(limitedDeniedBody.error.code, "profile_model_not_allowed");

    const deniedCountTokens = await fetch(`${endpoint}/v1/messages/count_tokens`, {
      body: JSON.stringify({
        messages: [{ role: "user", content: "hello" }],
        model: "Provider/beta"
      }),
      headers: {
        ...authHeaders("profile-alpha-key"),
        "content-type": "application/json"
      },
      method: "POST"
    });
    const deniedCountTokensBody = await deniedCountTokens.json();
    assert.equal(deniedCountTokens.status, 403);
    assert.equal(deniedCountTokensBody.error.code, "profile_model_not_allowed");

    const allowedClaudeAppCountTokens = await fetchJson(`${endpoint}/v1/messages/count_tokens`, {
      body: JSON.stringify({
        messages: [{ role: "user", content: "hello" }],
        model: alphaClaudeAppRouteId
      }),
      headers: {
        ...authHeaders("profile-alpha-claude-app-limited-key"),
        "content-type": "application/json"
      },
      method: "POST"
    });
    assert.equal(typeof allowedClaudeAppCountTokens.input_tokens, "number");
    const previousVariants = process.env.CCR_DESKTOP_EFFORT_VARIANTS;
    process.env.CCR_DESKTOP_EFFORT_VARIANTS = "1";
    t.after(() => {
      if (previousVariants === undefined) delete process.env.CCR_DESKTOP_EFFORT_VARIANTS;
      else process.env.CCR_DESKTOP_EFFORT_VARIANTS = previousVariants;
    });
    const countVariant = (model) => fetch(`${endpoint}/v1/messages/count_tokens`, {
      body: JSON.stringify({ model, messages: [{ role: "user", content: "hello" }] }),
      headers: { ...authHeaders("profile-alpha-key"), "content-type": "application/json" },
      method: "POST"
    });
    const variant = name => `anthropic/claude-ccr-e-high-h${Buffer.from(`Provider/${name}`).toString("hex")}`;
    const allowedVariant = await countVariant(variant("alpha"));
    assert.equal(allowedVariant.status, 200);
    assert.deepEqual(await allowedVariant.json(), allowedClaudeAppCountTokens);
    assert.equal((await countVariant(variant("beta"))).status, 403);
    assert.equal((await countVariant("anthropic/claude-ccr-e-high-hzzz")).status, 400);


    const previousDesktopProvider = process.env.CCR_CLAUDE_DESKTOP_PROVIDER;
    process.env.CCR_CLAUDE_DESKTOP_PROVIDER = "Eden-AI";
    t.after(() => {
      if (previousDesktopProvider === undefined) delete process.env.CCR_CLAUDE_DESKTOP_PROVIDER;
      else process.env.CCR_CLAUDE_DESKTOP_PROVIDER = previousDesktopProvider;
    });
    const bare = "claude-opus-5-5";
    const eden = "Eden-AI/claude-opus-5.5";
    config.Providers = [...config.Providers,
      { name: "Official", models: [bare], type: "anthropic_messages" },
      { name: "Eden-AI", models: ["claude-opus-5.5"], type: "anthropic_messages" }
    ];
    for (const [id, model] of [["bare-only", bare], ["eden-only", eden]]) {
      const profile = { agent: "claude-code", enabled: true, id, model, availableModels: [model], scope: "ccr" };
      config.profile.profiles.push(profile);
      config.APIKEYS.push({ id: profileApiKeyId(profile), name: id, key: id });
    }

    const upstreamModels = [];
    const core = createServer(async (request, response) => {
      const chunks = [];
      for await (const chunk of request) chunks.push(chunk);
      if (request.url === "/v1/messages") upstreamModels.push(JSON.parse(Buffer.concat(chunks)).model);
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify({
        id: "msg_test", type: "message", role: "assistant", model: "claude-opus-5.5",
        content: [{ type: "text", text: "ok" }], usage: { input_tokens: 1, output_tokens: 1 }
      }));
    });
    try {
      await listen(core);
      status.coreEndpoint = `http://127.0.0.1:${serverPort(core)}`;
      const call = (path, key, model) => fetch(endpoint + path, {
        method: "POST",
        headers: { ...authHeaders(key), "content-type": "application/json" },
        body: JSON.stringify({ model, max_tokens: 8, messages: [{ role: "user", content: "hello" }] })
      });
      for (const path of ["/v1/messages", "/v1/messages/count_tokens"]) {
        const deniedEden = await call(path, "bare-only", eden);
        assert.equal(deniedEden.status, 403, await deniedEden.text());
        const deniedAlias = await call(path, "bare-only", bare);
        assert.equal(deniedAlias.status, 403, await deniedAlias.text());
        const allowedAlias = await call(path, "eden-only", bare);
        assert.equal(allowedAlias.status, 200, await allowedAlias.text());
      }
      assert.equal(upstreamModels.length, 1);
      assert.match(upstreamModels[0], /claude-opus-5\.5$/);
    } finally {
      await closeServer(core);
    }
  } finally {
    await closeServer(server);
  }
});

function createProfileAllowlistHttpTestConfig() {
  const alphaProfile = {
    agent: "claude-code",
    enabled: true,
    id: "alpha-profile",
    model: "Provider/alpha",
    name: "Alpha Profile",
    scope: "global",
    availableModels: ["Provider/alpha"]
  };
  const betaProfile = {
    agent: "codex",
    enabled: true,
    id: "beta-profile",
    model: "Provider/beta",
    name: "Beta Profile",
    scope: "ccr",
    availableModels: ["Provider/beta"]
  };
  const config = createDefaultAppConfig();
  config.APIKEY = "gateway-key";
  config.APIKEYS = [
    {
      createdAt: "2026-01-01T00:00:00.000Z",
      id: "gateway",
      key: "gateway-key",
      name: "Gateway"
    },
    {
      createdAt: "2026-01-01T00:00:00.000Z",
      id: profileApiKeyId(alphaProfile),
      key: "profile-alpha-key",
      name: "Profile: Alpha Profile"
    },
    {
      createdAt: "2026-01-01T00:00:00.000Z",
      id: profileApiKeyId(alphaProfile),
      key: "profile-alpha-limited-key",
      limits: { maxRequests: 1, windowMs: 60_000 },
      name: "Profile: Alpha Profile"
    },
    {
      createdAt: "2026-01-01T00:00:00.000Z",
      id: profileApiKeyId(alphaProfile),
      key: "profile-alpha-claude-app-key",
      name: "Claude App"
    },
    {
      createdAt: "2026-01-01T00:00:00.000Z",
      id: profileApiKeyId(alphaProfile),
      key: "profile-alpha-claude-app-limited-key",
      limits: { maxRequests: 1, windowMs: 60_000 },
      name: "Claude App"
    },
    {
      createdAt: "2026-01-01T00:00:00.000Z",
      id: profileApiKeyId(betaProfile),
      key: "profile-beta-key",
      name: "Profile: Beta Profile"
    }
  ];
  config.Providers = [{
    api_key: "test-provider-key",
    base_url: "http://127.0.0.1:1/v1",
    models: ["alpha", "beta", "gamma"],
    modelMetadata: Object.fromEntries(["alpha", "beta"].map(model =>
      [model, { supportedReasoningLevels: [{ effort: "high" }] }]
    )),
    name: "Provider",
    type: "openai_responses"
  }];
  config.profile = {
    ...config.profile,
    enabled: true,
    profiles: [alphaProfile, betaProfile]
  };
  config.gateway.enabled = true;
  return config;
}

function authHeaders(token) {
  return {
    authorization: `Bearer ${token}`
  };
}

async function fetchJson(url, init) {
  const response = await fetch(url, init);
  const text = await response.text();
  assert.equal(response.status, 200, text);
  return JSON.parse(text);
}

function listen(server) {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.off("error", reject);
      resolve();
    });
  });
}

function serverPort(server) {
  const address = server.address();
  assert.equal(typeof address, "object");
  assert.ok(address);
  return address.port;
}

function closeServer(server) {
  return new Promise((resolve, reject) => {
    if (!server.listening) {
      resolve();
      return;
    }
    server.close((error) => {
      error ? reject(error) : resolve();
    });
  });
}

async function unsupportedHandler() {
  throw new Error("not supported in this test");
}

function isLocalListenUnavailable(error) {
  return error && typeof error === "object" && (error.code === "EPERM" || error.code === "EACCES");
}

function formatError(error) {
  return error instanceof Error ? error.message : String(error);
}
