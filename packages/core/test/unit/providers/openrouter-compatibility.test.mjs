import assert from "node:assert/strict";
import path from "node:path";
import test from "node:test";
import { createDefaultAppConfig } from "@ccr/core/config/default-config.ts";
import { getProviderCatalogModels } from "@ccr/core/providers/model-catalog.ts";
import { providerCapabilityForClientProtocol } from "@ccr/core/providers/runtime-topology.ts";
import { createClaudeCliAutoCompactWindows } from "@ccr/core/gateway/features/model-discovery.ts";

// A distinct aggregate alias is a regression fixture, not a guaranteed upstream ID.
process.env.CCR_MODEL_CATALOG_PATH = path.resolve("packages/core/test/fixtures/model-catalog-compatibility.json");

const baseUrl = "https://openrouter.ai/api/v1";
const provider = {
  name: "OpenRouter", api_base_url: baseUrl,
  models: ["fixture/router-model", "openrouter/fixture/router-model"],
  capabilities: ["anthropic_messages", "openai_chat_completions", "openai_responses"].map((type) => ({ type, baseUrl }))
};

test("#1779 OpenRouter exact source limits override cross-provider merged maxima", () => {
  const metadata = getProviderCatalogModels({ providerPresetId: "openrouter" }).modelMetadata;
  const exact = metadata["fixture/router-model"];
  const aggregate = metadata["openrouter/fixture/router-model"];
  assert.equal(exact?.contextWindow, 524_288);
  assert.equal(exact?.maxOutputTokens, 32_000);
  assert.equal(aggregate?.contextWindow, 1_048_576);
  assert.equal(aggregate?.maxOutputTokens, 64_000);
});

test("#1779 Claude context cache uses provider limits and explicit discovery overrides", () => {
  const config = { ...createDefaultAppConfig(), Providers: [provider] };
  let windows = createClaudeCliAutoCompactWindows(config);
  assert.equal(windows["OpenRouter/fixture/router-model"], 524_288);
  assert.equal(windows["OpenRouter/openrouter/fixture/router-model"], 1_000_000);
  config.Providers = [{ ...provider, models: ["fixture/router-model:free"], modelMetadata: {
    "fixture/router-model:free": { contextWindow: 1_000_000 }
  } }];
  windows = createClaudeCliAutoCompactWindows(config);
  assert.equal(windows["OpenRouter/fixture/router-model:free"], 1_000_000);
});

test("#1779 OpenRouter prefers Chat for Anthropic clients without overriding single-protocol choices", () => {
  assert.equal(providerCapabilityForClientProtocol(provider, "anthropic_messages").type, "openai_chat_completions");
  assert.equal(providerCapabilityForClientProtocol({ ...provider, capabilities: [provider.capabilities[0]] }, "anthropic_messages").type, "anthropic_messages");
  assert.equal(providerCapabilityForClientProtocol({
    ...provider, api_base_url: "https://example.test/v1",
    capabilities: provider.capabilities.map((item) => ({ ...item, baseUrl: "https://example.test/v1" }))
  }, "anthropic_messages").type, "anthropic_messages");
});
