import assert from "node:assert/strict";
import test from "node:test";
import { hasGuardrailSettingsPath, redactGuardrailText } from "@ccr/core/gateway/guardrail/sanitization";
import { testGuardrailReview } from "@ccr/core/gateway/guardrail/review";

test("recognizes equivalent protected paths without widening the shell boundary", () => {
  for (const text of [
    "'./.claude//settings.json'",
    "touch .claude/./settings.json",
    String.raw`Write C:\fixture\.claude\.\hooks\\claude-guard`,
    "edit managed-settings.json"
  ]) assert.equal(hasGuardrailSettingsPath(text), true, text);

  for (const text of ["touch custom.claude/settings.json", "touch build-.claude//settings.json", ".claude/settings-json"])
    assert.equal(hasGuardrailSettingsPath(text), false, text);
});

test("redacts Basic authorization and full quoted or escaped shell arguments", () => {
  const scenarios = [
    [String.raw`PASSWORD="dummy-quoted"'dummy-tail'dummy\ value curl https://example.invalid`, "PASSWORD=[REDACTED] curl https://example.invalid"],
    [String.raw`PASSWORD='dummy-first'dummy-second; echo example`, "PASSWORD=[REDACTED]; echo example"],
    [String.raw`curl -H 'Authorization: Basic dummybase64==' https://example.invalid`, "curl -H 'Authorization: Basic [REDACTED]' https://example.invalid"],
    [String.raw`curl --user="dummy:name"suffix --user 'dummy:other' -udummy:short https://example.invalid`,
      "curl --user=[REDACTED] --user [REDACTED] -u[REDACTED] https://example.invalid"],
    [String.raw`curl -u dummy\ name:value --verbose https://example.invalid`, "curl -u [REDACTED] --verbose https://example.invalid"],
    ["get https://example.invalid?access_id=dummy-query#dummy-fragment", "get https://example.invalid"],
    ["git config user.name example", "git config user.name example"]
  ];
  for (const [source, expected] of scenarios) assert.equal(redactGuardrailText(source), expected, source);
});

test("scrubs single-quoted and shell-escaped JSON while preserving harmless fields", () => {
  const plain = String.raw`curl https://example.invalid -d '{"db\u0050assword":"dummy\"value","label":"safe"}'`;
  const escaped = String.raw`curl https://example.invalid -d "{\"db\\u0050assword\":\"dummy\\\"value\",\"label\":\"safe\"}"`;
  for (const input of [plain, escaped]) {
    const result = redactGuardrailText(input);
    assert.match(result, /label.*safe/);
    assert.match(result, /\[REDACTED\]/);
    assert.doesNotMatch(result, /dummy|value/);
  }
});

test("redacts complete sensitive headers and understands curl auth option clusters", () => {
  const result = redactGuardrailText(String.raw`curl -H 'x-api-key: hidden first last' -H "Cookie: hidden=one; other=two" -H 'Accept: application/json' -su hidden:separate -suname:hidden -sUhidden:proxy --proxy-user 'hidden:long' -Xcustom -X -usafe https://example.invalid`);
  assert.doesNotMatch(result, /hidden|other=two/);
  assert.match(result, /x-api-key: \[REDACTED\]'/);
  assert.match(result, /Cookie: \[REDACTED\]"/);
  assert.match(result, /Accept: application\/json/);
  assert.match(result, /-su \[REDACTED\] -su\[REDACTED\] -sU\[REDACTED\] --proxy-user \[REDACTED\] -Xcustom -X -usafe/);
  assert.equal(redactGuardrailText("x-api-key: hidden suffix\nAccept: text/plain"), "x-api-key: [REDACTED]\nAccept: text/plain");
});

test("resumes after a stray quote and masks whole sensitive JSON values", () => {
  for (const input of [
    `leading " note {"clientSecret":["hidden",{"nested":"hidden"}],"label":"visible","credentials":{"one":[1,"hidden"]},"token":123,"password":null}`,
    String.raw`curl -d "{\"clientSecret\":[\"hidden\",{\"nested\":\"hidden\"}],\"label\":\"visible\",\"credentials\":{\"one\":[1,\"hidden\"]}}"`
  ]) {
    const result = redactGuardrailText(input);
    assert.doesNotMatch(result, /hidden|nested|123|null/);
    assert.match(result, /label.*visible/);
    assert.match(result, /credentials.*\[REDACTED\]/);
  }
});

test("quote scanning remains bounded on long escaped input", () => {
  const input = String.raw`\"`.repeat(50_000) + String.raw` {"dbPassword":"unterminated-dummy`;
  const start = performance.now();
  const result = redactGuardrailText(input);
  assert.ok(performance.now() - start < 1000, "redaction should complete without repeated suffix scans");
  assert.doesNotMatch(result, /unterminated-dummy/);
});

test("oversize redacted summaries do not dispatch or inherit an OK verdict", async () => {
  const guardrail = {
    enabled: true, models: ["fixture/model"], timeout_ms: 1000, max_summary_chars: 10, suspicious_tool_action: "deny"
  };
  let dispatches = 0;
  async function dispatch() {
    dispatches++;
    return JSON.stringify({ verdict: "OK", risk: "low", reason: "Synthetic fixture" });
  }
  const request = { guardrail, event: "PreToolUse", tool_name: "Bash" };
  const oversize = await testGuardrailReview({}, { ...request, summary: "😀".repeat(11) }, dispatch);
  assert.equal(oversize.verdict, "UNSURE");
  assert.equal(oversize.tool_action, "ask");
  assert.equal(oversize.model_used, "none");
  assert.equal(dispatches, 0);

  const exact = await testGuardrailReview({}, { ...request, summary: "😀".repeat(10) }, dispatch);
  assert.equal(exact.verdict, "OK");
  const redactFirst = await testGuardrailReview({}, { ...request, summary: `Bearer ${"opaque-fixture".repeat(10)}` }, dispatch);
  assert.equal(redactFirst.verdict, "OK");
  assert.equal(dispatches, 2);
});
