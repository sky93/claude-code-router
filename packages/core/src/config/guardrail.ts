import type { GuardrailConfig } from "@ccr/core/contracts/app";

export const maxGuardrailReviewerSelectorLength = 300;

export function guardrailClientKeyId(config: unknown): string | undefined {
  const policy = config && typeof config === "object" && "guardrail" in config ? config.guardrail : undefined;
  if (!policy || typeof policy !== "object" || Array.isArray(policy)) return undefined;
  const keyId = "client_key_id" in policy && typeof policy.client_key_id === "string" ? policy.client_key_id.trim() : "";
  return keyId || "claude-guard";
}

export function normalizeGuardrailConfig(value: unknown): GuardrailConfig | undefined {
  if (!value || typeof value !== "object" || Array.isArray(value)) return undefined;
  const guardrail = value as Record<string, unknown>;
  const bounded = (number: unknown, fallback: number, maximum: number) =>
    typeof number === "number" && Number.isInteger(number) && number > 0 ? Math.min(number, maximum) : fallback;
  const keyId = typeof guardrail.client_key_id === "string" ? guardrail.client_key_id.trim() : "";
  const instructions = typeof guardrail.reviewer_instructions === "string" ? guardrail.reviewer_instructions.trim().slice(0, 4000) : "";
  return {
    enabled: guardrail.enabled === true,
    models: Array.isArray(guardrail.models)
      ? [...new Set(guardrail.models.filter((item): item is string => typeof item === "string")
        .map((item) => item.trim()).filter((item) => item && item.length <= maxGuardrailReviewerSelectorLength))].slice(0, 10)
      : [],
    timeout_ms: bounded(guardrail.timeout_ms, 4000, 30_000),
    max_summary_chars: bounded(guardrail.max_summary_chars, 2000, 8000),
    ...(keyId ? { client_key_id: keyId } : {}),
    ...(instructions ? { reviewer_instructions: instructions } : {}),
    ...(guardrail.suspicious_tool_action === "deny" || guardrail.suspicious_tool_action === "ask"
      ? { suspicious_tool_action: guardrail.suspicious_tool_action } : {})
  };
}
