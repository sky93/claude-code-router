import { effectiveContextWindowPercentFor, type ApiKeyConfig, type AppConfig, type ProfileConfig } from "@ccr/core/contracts/app";
import { buildClaudeAppGatewayModelRoutes, type ClaudeAppGatewayInferenceModel } from "@ccr/core/agents/claude-app/gateway-routes";
import { claudeAppGatewayModelRouteOptions } from "@ccr/core/gateway/internal/shared";
import { filterModelIdsForProfile, profileForApiKey } from "@ccr/core/profiles/model-allowlist";
import { modelRegistryForConfig } from "@ccr/core/routing/model-registry";

export const desktopManagedBootstrapPath = "/api/ccr/desktop/bootstrap";
export const desktopManagedBootstrapHeaders = {
  "Cache-Control": "no-store",
  "Vary": "Authorization, X-API-Key"
};

export type DesktopManagedBootstrapResponse = {
  inferenceCredentialKind: "static";
  inferenceGatewayApiKey: string;
  inferenceGatewayAuthScheme: "bearer";
  inferenceGatewayBaseUrl: string;
  inferenceModels: ClaudeAppGatewayInferenceModel[];
  inferenceProvider: "gateway";
};

type DesktopManagedBootstrapResult =
  | { status: 200; body: DesktopManagedBootstrapResponse }
  | { status: 401 | 403 | 404 | 503; body: { error: { message: string } } };

function bootstrapError(status: 401 | 403 | 404 | 503, message: string): DesktopManagedBootstrapResult {
  return { status, body: { error: { message } } };
}

/** Never derive the URL from request headers: Desktop will send its key to this address. */
function configuredGatewayUrl(value: string | undefined): string | undefined {
  if (!value) return undefined;
  try {
    const url = new URL(value);
    if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash) return undefined;
    return url.href.replace(/\/+$/, "");
  } catch {
    return undefined;
  }
}

export function buildDesktopManagedInferenceModels(config: AppConfig, profile: ProfileConfig): ClaudeAppGatewayInferenceModel[] {
  const routes = buildClaudeAppGatewayModelRoutes(config, {
    ...claudeAppGatewayModelRouteOptions,
    defaultTargetModel: profile.model
  });
  const allowed = new Set(filterModelIdsForProfile(config, routes.map((route) => route.targetModel), profile));
  const registry = modelRegistryForConfig(config);
  const seen = new Set<string>();
  // For a model advertised both with and without long context, use one Desktop
  // entry. Its supports1m/prefer1m flags select the long-context route.
  const longContext = new Set(routes.filter((route) => route.oneMillionContext).map((route) => route.targetModel));
  return routes.flatMap((route) => {
    if (!allowed.has(route.targetModel) || seen.has(route.targetModel)) return [];
    seen.add(route.targetModel);
    const resolved = registry.resolveProviderModel(route.targetModel);
    const metadata = resolved?.provider.modelMetadata?.[resolved.model];
    const behavesAs = metadata?.desktopBehavesAs?.trim();
    const maxEffort = metadata?.desktopMaxEffort;
    const configuredWindow = metadata?.contextWindow ?? metadata?.maxContextWindow;
    const effectiveWindow = configuredWindow === undefined
      ? undefined
      : Math.floor(configuredWindow * (effectiveContextWindowPercentFor(metadata) ?? 100) / 100);
    const supports1m = longContext.has(route.targetModel) && (effectiveWindow === undefined || effectiveWindow >= 1_000_000);
    return [{
      labelOverride: route.displayName,
      name: route.id,
      ...(supports1m ? { supports1m: true as const, prefer1m: true as const } : {}),
      ...(behavesAs ? { behavesAs } : {}),
      ...(maxEffort ? { maxEffort } : {})
    }];
  });
}

export function createDesktopManagedBootstrapResponse(
  config: AppConfig,
  apiKey: ApiKeyConfig | undefined,
  gatewayUrl = process.env.CCR_DESKTOP_BOOTSTRAP_GATEWAY_URL
): DesktopManagedBootstrapResult {
  const endpoint = configuredGatewayUrl(gatewayUrl);
  if (!endpoint) return bootstrapError(404, "Desktop managed bootstrap is not configured.");
  if (!apiKey) return bootstrapError(401, "A valid CCR profile API key is required.");
  const profile = profileForApiKey(config, apiKey);
  if (profile?.agent !== "claude-code" || profile.surface === "cli") {
    return bootstrapError(403, "A CCR API key for a Desktop-capable Claude Code profile is required.");
  }
  const inferenceModels = buildDesktopManagedInferenceModels(config, profile);
  if (!inferenceModels.length) return bootstrapError(503, "No gateway models are available for this profile.");
  return {
    status: 200,
    body: {
      inferenceCredentialKind: "static",
      inferenceGatewayApiKey: apiKey.key,
      inferenceGatewayAuthScheme: "bearer",
      inferenceGatewayBaseUrl: endpoint,
      inferenceModels,
      inferenceProvider: "gateway"
    }
  };
}
