import { randomUUID } from "node:crypto";
import { ccrRoutedModelHeader } from "@ccr/core/gateway/core-runtime/router-plugin-contract";
import { guardrailMarkerHeader, guardrailReviewPath, type GuardrailDispatch } from "@ccr/core/gateway/guardrail/review";
import { cancelResponseBody, fetchUpstreamWithFallback } from "@ccr/core/gateway/upstream/executor";
import { shouldRecordRequestLogs } from "@ccr/core/observability/raw-trace-sync";
import { recordGatewayRequestLog } from "@ccr/core/observability/request-log-store";
import { recordProviderCredentialOutcome } from "@ccr/core/providers/credential-pool";
import { modelRegistryForConfig, parseProviderModelSelector } from "@ccr/core/routing/model-registry";
import { sanitizeHeaderValue } from "@ccr/core/providers/runtime-topology";

export async function dispatchGuardrailReview(input: Parameters<GuardrailDispatch>[0] & {
  coreAuthToken: string; coreEndpoint: string; singleRuntime?: boolean;
}): Promise<string> {
  const { config, model, signal } = input;
  const selected = parseProviderModelSelector(model) && modelRegistryForConfig(config).resolveProviderModel(model);
  if (!selected || !input.coreAuthToken || !input.coreEndpoint) throw new Error("Reviewer route is unavailable.");
  const selector = `${selected.provider.name}/${selected.model}`;
  const requestId = randomUUID();
  const startedAt = new Date().toISOString();
  const start = performance.now();
  const path = "/v1/messages";
  let statusCode = 502;
  try {
    // Dispatch directly to the private core, never through the public request pipeline.
    // CCR converts from its Messages frontend to the chosen provider's configured protocol.
    const result = await fetchUpstreamWithFallback({
      config, coreAuthToken: input.coreAuthToken, signal,
      fallback: { mode: "off", models: [], retryCount: 0 },
      headers: {
        "anthropic-version": "2023-06-01",
        "content-type": "application/json",
        ...(input.singleRuntime ? { authorization: `Bearer ${input.coreAuthToken}` } : {}),
        [ccrRoutedModelHeader]: sanitizeHeaderValue(selector),
        [guardrailMarkerHeader]: "1",
        "x-client-request-id": requestId
      },
      method: "POST",
      path,
      routedModel: selector,
      upstreamUrl: new URL(path, input.coreEndpoint).toString(),
      body: Buffer.from(JSON.stringify({
        model: selector, temperature: 0, max_tokens: 180, stream: false,
        system: input.system, messages: [{ role: "user", content: input.prompt }]
      }))
    });
    const response = result.response;
    statusCode = response.status;
    recordProviderCredentialOutcome(config, "POST", result.attempt, statusCode, response.headers);
    if (!response.ok) {
      void cancelResponseBody(response);
      throw new Error("Reviewer provider failed.");
    }
    statusCode = 502;
    const message = await readReviewerMessage(response);
    statusCode = response.status;
    return message;
  } catch (error) {
    if (signal.aborted) statusCode = 504;
    throw error;
  } finally {
    if (shouldRecordRequestLogs(config)) {
      recordGatewayRequestLog({
        bodyCapturePolicy: "none", captureBody: false, client: "Guardrail", requestId, startedAt,
        durationMs: Math.round(performance.now() - start), method: "POST", path: guardrailReviewPath,
        url: guardrailReviewPath, providerName: selected.provider.name, model: selected.model,
        requestedModel: model, resolvedModel: selected.model, requestBody: Buffer.alloc(0),
        requestHeaders: { [guardrailMarkerHeader]: "1" }, statusCode
      });
    }
  }
}

async function readReviewerMessage(response: Response): Promise<string> {
  const reader = response.body?.getReader();
  if (!reader) throw new Error("Empty reviewer response.");
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > 32 * 1024) throw new Error("Reviewer response is too large.");
      chunks.push(value);
    }
  } catch (error) {
    void reader.cancel().catch(() => undefined);
    throw error;
  } finally {
    reader.releaseLock();
  }
  const result = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks, size)));
  if (!Array.isArray(result?.content) || result.stop_reason === "max_tokens" || result.stop_reason === "tool_use") {
    throw new Error("Invalid reviewer response envelope.");
  }
  return result.content.flatMap((part: { type?: unknown; text?: unknown } | null) =>
    part?.type === "text" && typeof part.text === "string" ? [part.text] : []).join("");
}
