import assert from "node:assert/strict";
import test from "node:test";
import { formatProviderAccountMeterValue } from "@ccr/ui/pages/home/shared/provider-accounts.ts";
import { createProviderAccountDraftFromConfig } from "@ccr/ui/pages/home/shared/providers.ts";

const meter = { id: "balance", kind: "balance" as const, label: "Balance", remaining: 10, source: "http-json" as const };

test("provider quota formatting keeps tokens and dollars distinct", () => {
  assert.equal(formatProviderAccountMeterValue({ ...meter, kind: "tokens", unit: "tokens" }), "10 tokens");
  assert.equal(formatProviderAccountMeterValue({ ...meter, unit: "USD" }), "$10");
});

test("keeps server-only usage ledger configs in the Raw editor", () => {
  const draft = createProviderAccountDraftFromConfig({ enabled: true, connectors: [{
    type: "http-json", auth: "usage-ledger", endpoint: "https://ledger.example/usage/eden-ai",
    mapping: { meters: [{ id: "balance", kind: "balance", label: "Key balance", unit: "$.unit", remaining: "$.balance.remaining" }] }
  }] });
  assert.equal(draft.accountMode, "raw");
  assert.equal(JSON.parse(draft.accountConnectorsText)[0].auth, "usage-ledger");
});
