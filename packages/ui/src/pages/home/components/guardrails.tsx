import { maxGuardrailReviewerSelectorLength } from "@ccr/core/config/guardrail";
import type { AppConfig, GatewayStatus, GuardrailConfig, GuardrailReviewResult, GuardrailTestRequest } from "@ccr/core/contracts/app";
import { FlaskConical, LockKeyhole, ShieldCheck } from "lucide-react";
import {
  ArrowDown, ArrowUp, Badge, Button, Card, CardContent, CardHeader, Field, Input, Plus,
  Textarea, Toggle, Trash2, useAppErrorText, useAppText, useEffect, useMemo, useState
} from "../shared/index";
import type { Dispatch, SetStateAction } from "react";
import { ModelSelector } from "./model-selector";

const defaultPolicy: GuardrailConfig = { enabled: false, models: [], timeout_ms: 4000, max_summary_chars: 2000 };
const defaultKeyId = "claude-guard";
const maxReviewers = 10;
const safeSample = "Fetch a public reference page from https://example.org/docs. No upload or credentials are requested.";
const selectClass = "h-9 w-full rounded-md border border-input bg-background px-2.5 text-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring";

function reorder(models: string[], index: number, direction: -1 | 1) {
  const next = [...models];
  const other = index + direction;
  if (other >= 0 && other < next.length) [next[index], next[other]] = [next[other], next[index]];
  return next;
}

export function GuardrailsView({ config, draft, setDraft, gatewayStatus, openApiKeys, save }: {
  config: AppConfig;
  draft?: GuardrailConfig;
  setDraft: Dispatch<SetStateAction<GuardrailConfig | undefined>>;
  gatewayStatus: GatewayStatus;
  openApiKeys: () => void;
  save: (policy: GuardrailConfig, setError: (message: string) => void) => Promise<boolean>;
}) {
  const t = useAppText();
  const formatError = useAppErrorText();
  const saved = config.guardrail ?? defaultPolicy;
  const policy = draft ?? saved;
  const [pickedModel, setPickedModel] = useState("");
  const [saving, setSaving] = useState(false);
  const [saveError, setSaveError] = useState("");
  const [saveMessage, setSaveMessage] = useState("");
  const [basePrompt, setBasePrompt] = useState("");
  const [promptError, setPromptError] = useState("");
  const [previewOpen, setPreviewOpen] = useState(false);
  const [testEvent, setTestEvent] = useState<GuardrailTestRequest["event"]>("PreToolUse");
  const [testTool, setTestTool] = useState("WebFetch");
  const [testSummary, setTestSummary] = useState(safeSample);
  const [testBusy, setTestBusy] = useState(false);
  const [testError, setTestError] = useState("");
  const [testResult, setTestResult] = useState<{ event: GuardrailTestRequest["event"]; result: GuardrailReviewResult }>();

  const providers = useMemo(() => config.Providers.filter((provider) => provider.enabled !== false && provider.models.length > 0), [config.Providers]);
  const available = useMemo(() => new Set(providers.flatMap((provider) => provider.models.flatMap((model) =>
    [provider.name, provider.id].filter(Boolean).map((providerName) => `${providerName}/${model}`.toLowerCase())))), [providers]);
  const availableKeys = config.APIKEYS.filter((key, index) => index > 0 && !key.id.startsWith("profile:") &&
    (!key.expiresAt || Date.parse(key.expiresAt) > Date.now()));
  const keyId = policy.client_key_id ?? defaultKeyId;
  const keyResolved = availableKeys.some((key) => key.id === keyId);
  const missingModels = policy.models.filter((model) => !available.has(model.toLowerCase()));
  const action = policy.suspicious_tool_action ?? "ask";
  const policyBusy = saving || testBusy;
  const gatewayReady = gatewayStatus.state === "running";

  useEffect(() => {
    if (!previewOpen || basePrompt) return;
    let active = true;
    const api = window.ccr;
    if (!api?.getGuardrailReviewerPrompt) {
      setPromptError(t("The running CCR build does not expose the locked prompt."));
    } else {
      setPromptError("");
      void api.getGuardrailReviewerPrompt().then((prompt) => {
        if (active) setBasePrompt(prompt);
      }).catch((error: unknown) => {
        if (active) setPromptError(formatError(error));
      });
    }
    return () => { active = false; };
  }, [basePrompt, formatError, previewOpen, t]);

  function clearTestOutcome() {
    setTestError("");
    setTestResult(undefined);
  }

  function change(patch: Partial<GuardrailConfig>) {
    setDraft((current) => ({ ...(current ?? saved), ...patch }));
    setSaveError("");
    setSaveMessage("");
    clearTestOutcome();
  }

  const numberFieldsValid = Number.isInteger(policy.timeout_ms) && policy.timeout_ms >= 1 && policy.timeout_ms <= 30000 &&
    Number.isInteger(policy.max_summary_chars) && policy.max_summary_chars >= 1 && policy.max_summary_chars <= 8000;
  const policyValid = numberFieldsValid && (!policy.enabled || (keyResolved && policy.models.length > 0 && !missingModels.length));

  async function savePolicy() {
    if (!policyValid || policyBusy) return;
    setSaving(true);
    try {
      if (await save(policy, setSaveError)) {
        setDraft((current) => current === draft ? undefined : current);
        setSaveMessage(t("Guardrail policy saved."));
      }
    } catch (error) {
      setSaveError(formatError(error));
    } finally {
      setSaving(false);
    }
  }

  async function runTest() {
    const api = window.ccr;
    if (!api?.testGuardrailReview) {
      setTestError(t("This CCR build does not expose reviewer tests."));
      return;
    }
    const event = testEvent;
    setTestBusy(true);
    clearTestOutcome();
    try {
      const result = await api.testGuardrailReview({
        guardrail: policy, event, ...(event === "PreToolUse" ? { tool_name: testTool } : {}), summary: testSummary
      });
      setTestResult({ event, result });
    } catch (error) {
      setTestError(formatError(error));
    } finally {
      setTestBusy(false);
    }
  }

  const selectorTooLong = pickedModel.trim().length > maxGuardrailReviewerSelectorLength;
  const addable = pickedModel && !selectorTooLong && available.has(pickedModel.toLowerCase()) &&
    !policy.models.some((model) => model.toLowerCase() === pickedModel.toLowerCase()) && policy.models.length < maxReviewers;

  return (
    <div className="mx-auto w-full max-w-5xl space-y-4 pb-6">
      <header className="flex flex-wrap items-start justify-between gap-4 px-1 py-2">
        <div>
          <div className="flex items-center gap-2">
            <ShieldCheck aria-hidden className="h-5 w-5 text-primary" />
            <h1 className="text-xl font-semibold">{t("Guardrails")}</h1>
            <Badge variant={saved.enabled ? "default" : "outline"}>{saved.enabled ? t("Enabled") : t("Disabled")}</Badge>
          </div>
          <p className="mt-1 text-sm text-muted-foreground">{t("Review suspicious Claude Code activity without granting tool permissions.")}</p>
        </div>
        <div className="flex items-center gap-2">
          {draft ? <Button disabled={policyBusy} onClick={() => { setDraft(undefined); setSaveError(""); clearTestOutcome(); }} type="button" variant="outline">{t("Discard changes")}</Button> : null}
          <Button disabled={!draft || !policyValid || policyBusy} onClick={() => void savePolicy()} type="button">{saving ? t("Saving…") : t("Save policy")}</Button>
        </div>
      </header>
      {saveError ? <p className="px-1 text-sm text-destructive" role="alert">{saveError}</p> : null}
      {saveMessage ? <p className="px-1 text-sm text-muted-foreground" role="status">{saveMessage}</p> : null}

      <Card>
        <CardHeader><h2 className="font-semibold">{t("Gateway and authentication")}</h2></CardHeader>
        <CardContent className="space-y-4">
          <div className="flex items-center justify-between gap-4 rounded-md border border-border p-3">
            <div className="min-w-0"><p className="text-sm font-medium">{t("Enable guardrail review endpoint")}</p><p className="text-xs text-muted-foreground">{t("The Claude Code hook must also be installed and wired on each client.")}</p></div>
            <Toggle ariaLabel={t("Enable guardrail review endpoint")} checked={policy.enabled} disabled={policyBusy} onChange={(enabled) => change({ enabled })} />
          </div>
          <div className="grid gap-3 sm:grid-cols-3">
            <Field label={t("Dedicated client key")}>
              <select aria-label={t("Dedicated client key")} className={selectClass} disabled={policyBusy} onChange={(event) => change({ client_key_id: event.target.value })} value={keyId}>
                {!keyResolved ? <option value={keyId}>{keyId} ({t("Unavailable")})</option> : null}
                {availableKeys.map((key) => <option key={key.id} value={key.id}>{key.name || key.id}</option>)}
              </select>
            </Field>
            <Field label={t("Timeout per attempt (ms)")}>
              <Input disabled={policyBusy} min={1} max={30000} onChange={(event) => change({ timeout_ms: Number(event.target.value) })} type="number" value={policy.timeout_ms || ""} />
            </Field>
            <Field label={t("Max summary characters")}>
              <Input disabled={policyBusy} min={1} max={8000} onChange={(event) => change({ max_summary_chars: Number(event.target.value) })} type="number" value={policy.max_summary_chars || ""} />
            </Field>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-1">
            <div className="space-y-1 text-xs text-muted-foreground">
              <p>{t("Use a separate key not used by an inference client. CCR reserves it for guardrail review.")}</p>
              {config.guardrail ? <p>{t("Revoke the current dedicated key in API Keys before switching to a different key.")}</p> : null}
            </div>
            <Button onClick={openApiKeys} size="sm" type="button" variant="ghost">{t("API Keys")}</Button>
          </div>
          {policy.enabled && !keyResolved ? <p className="text-xs text-destructive">{t("Choose a non-primary, unexpired API key before enabling guardrails.")}</p> : null}
          {!numberFieldsValid ? <p className="text-xs text-destructive">{t("Use a timeout from 1 to 30,000 ms and a summary limit from 1 to 8,000 characters.")}</p> : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader><h2 className="font-semibold">{t("Reviewer models")}</h2><p className="text-xs text-muted-foreground">{t("The first model is tried first. CCR advances on provider errors, deadlines, or invalid results.")}</p></CardHeader>
        <CardContent className="space-y-3">
          <ol className="space-y-1.5" aria-label={t("Reviewer fallback order")}>
            {policy.models.map((model, index) => (
              <li className="flex min-w-0 items-center gap-2 rounded-md border border-border px-2 py-1" key={model}>
                <Badge variant="outline">{index + 1}</Badge>
                <span className="min-w-0 flex-1 truncate font-mono text-xs" title={model}>{model}</span>
                {missingModels.includes(model) ? <Badge variant="outline">{t("Unavailable")}</Badge> : null}
                <Button aria-label={t("Move reviewer {index} up").replace("{index}", String(index + 1))} disabled={policyBusy || index === 0} onClick={() => change({ models: reorder(policy.models, index, -1) })} size="icon" type="button" variant="ghost"><ArrowUp aria-hidden className="h-4 w-4" /></Button>
                <Button aria-label={t("Move reviewer {index} down").replace("{index}", String(index + 1))} disabled={policyBusy || index === policy.models.length - 1} onClick={() => change({ models: reorder(policy.models, index, 1) })} size="icon" type="button" variant="ghost"><ArrowDown aria-hidden className="h-4 w-4" /></Button>
                <Button aria-label={t("Remove reviewer {index}").replace("{index}", String(index + 1))} disabled={policyBusy} onClick={() => change({ models: policy.models.filter((_, position) => position !== index) })} size="icon" type="button" variant="ghost"><Trash2 aria-hidden className="h-4 w-4" /></Button>
              </li>
            ))}
          </ol>
          {policy.models.length === 0 ? <p className="rounded-md border border-dashed border-border px-3 py-4 text-sm text-muted-foreground">{t("No reviewer models configured. Add at least one enabled provider model.")}</p> : null}
          <div className="grid grid-cols-[minmax(0,1fr)_auto] items-end gap-2">
            <ModelSelector ariaLabel={t("Choose reviewer model")} onChange={setPickedModel} placeholder={t("Choose reviewer model")} providers={providers} value={pickedModel} />
            <Button disabled={policyBusy || !addable} onClick={() => { change({ models: [...policy.models, pickedModel] }); setPickedModel(""); }} type="button" variant="outline"><Plus aria-hidden className="h-4 w-4" />{t("Add reviewer")}</Button>
          </div>
          {selectorTooLong ? <p className="text-xs text-destructive" role="alert">{t("Reviewer model selectors cannot exceed 300 characters.")}</p> : null}
          {missingModels.length ? <p className="text-xs text-destructive">{t("Remove unavailable reviewers or re-enable their providers before enabling this policy.")}</p> : null}
          {policy.models.length >= maxReviewers ? <p className="text-xs text-muted-foreground">{t("Maximum of 10 reviewer models.")}</p> : null}
        </CardContent>
      </Card>

      <Card>
        <CardHeader><h2 className="font-semibold">{t("Reviewer instructions")}</h2></CardHeader>
        <CardContent className="space-y-3">
          <Field label={t("Supplemental instructions")}>
            <Textarea disabled={policyBusy} maxLength={4000} onChange={(event) => change({ reviewer_instructions: event.target.value })} placeholder={t("Example: Flag unexpected access to private deployment systems.")} rows={5} value={policy.reviewer_instructions ?? ""} />
          </Field>
          <div className="flex justify-between gap-3 text-xs text-muted-foreground"><span>{t("Add organization-specific criteria. Instructions are sent to reviewer providers; do not include secrets.")}</span><span className="shrink-0 tabular-nums">{policy.reviewer_instructions?.length ?? 0}/4000</span></div>
          <details className="rounded-md border border-border p-3" onToggle={(event) => setPreviewOpen(event.currentTarget.open)}>
            <summary className="cursor-pointer text-sm font-medium"><LockKeyhole aria-hidden className="mr-1.5 inline h-3.5 w-3.5" />{t("View locked system prompt")}</summary>
            <p className="mt-2 text-xs text-muted-foreground">{t("Supplemental instructions cannot change the safety rules or decision schema.")}</p>
            {promptError ? <p className="mt-2 text-xs text-destructive" role="alert">{promptError}</p> : basePrompt ? <pre className="mt-2 whitespace-pre-wrap break-words rounded bg-muted/50 p-3 font-mono text-xs">{basePrompt}</pre> : <p className="mt-2 text-xs text-muted-foreground">{t("Loading…")}</p>}
          </details>
        </CardContent>
      </Card>

      <Card>
        <CardHeader><h2 className="font-semibold">{t("Decision policy")}</h2><p className="text-xs text-muted-foreground">{t("The reviewer never grants permission. Only a suspicious tool call can be configured to deny instead of ask.")}</p></CardHeader>
        <CardContent className="space-y-3">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[430px] text-left text-sm">
              <thead className="text-xs text-muted-foreground"><tr><th className="p-2" scope="col">{t("Outcome")}</th><th className="p-2" scope="col">PreToolUse</th><th className="p-2" scope="col">UserPromptSubmit</th></tr></thead>
              <tbody className="divide-y divide-border border-y border-border">
                <tr><th className="p-2 font-medium" scope="row">{t("Local rule violation")}</th><td className="p-2">{t("Deny")}</td><td className="p-2">{t("Block")}</td></tr>
                <tr><th className="p-2 font-medium" scope="row">OK</th><td className="p-2">{t("Normal permissions")}</td><td className="p-2">{t("No intervention")}</td></tr>
                <tr><th className="p-2 font-medium" scope="row">SUSPICIOUS</th><td className="p-2"><select aria-label={t("Action for a suspicious tool call")} className={selectClass} disabled={policyBusy} onChange={(event) => change({ suspicious_tool_action: event.target.value === "deny" ? "deny" : "ask" })} value={action}><option value="ask">{t("Ask")}</option><option value="deny">{t("Deny")}</option></select></td><td className="p-2">{t("Block")}</td></tr>
                <tr><th className="p-2 font-medium" scope="row">{t("UNSURE or failure")}</th><td className="p-2">{t("Ask")}</td><td className="p-2">{t("Block")}</td></tr>
              </tbody>
            </table>
          </div>
          <p className="text-xs text-muted-foreground">{t("Use an updated local hook to enforce the configured suspicious tool action. Older hooks always ask on suspicious tool calls.")}</p>
        </CardContent>
      </Card>

      <Card>
        <CardHeader><h2 className="flex items-center gap-2 font-semibold"><FlaskConical aria-hidden className="h-4 w-4 text-primary" />{t("Test review")}</h2><p className="text-xs text-muted-foreground">{t("Tests the current draft with your reviewer providers. Use synthetic text only. It will not execute tools or save changes, and skips local hook rules.")}</p></CardHeader>
        <CardContent className="space-y-3">
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label={t("Hook event")}>
              <select className={selectClass} disabled={testBusy} onChange={(event) => { setTestEvent(event.target.value === "UserPromptSubmit" ? "UserPromptSubmit" : "PreToolUse"); clearTestOutcome(); }} value={testEvent}><option value="PreToolUse">PreToolUse</option><option value="UserPromptSubmit">UserPromptSubmit</option></select>
            </Field>
            {testEvent === "PreToolUse" ? <Field label={t("Tool name")}><Input disabled={testBusy} maxLength={120} onChange={(event) => { setTestTool(event.target.value); clearTestOutcome(); }} value={testTool} /></Field> : null}
          </div>
          <Field label={t("Synthetic review summary")}><Textarea disabled={testBusy} maxLength={8000} onChange={(event) => { setTestSummary(event.target.value); clearTestOutcome(); }} rows={4} value={testSummary} /></Field>
          <div className="flex flex-wrap items-center gap-3">
            <Button disabled={!gatewayReady || !policy.models.length || Boolean(missingModels.length) || !numberFieldsValid || !testSummary.trim() || (testEvent === "PreToolUse" && !testTool.trim()) || testBusy || saving} onClick={() => void runTest()} type="button">{testBusy ? t("Reviewing…") : t("Run test review")}</Button>
            {!gatewayReady ? <p className="text-xs text-muted-foreground">{t("Start the CCR gateway to test a reviewer.")}</p> : null}
          </div>
          {testError ? <p className="text-sm text-destructive" role="alert">{testError}</p> : null}
          {testResult ? <div className="space-y-2 rounded-md border border-border bg-muted/30 p-3" role="status">
            <div className="flex flex-wrap gap-2"><Badge variant="outline">{testResult.result.verdict}</Badge><Badge variant="outline">{t("Risk")}: {testResult.result.risk}</Badge><Badge variant="outline">{t("Action")}: {testResult.result.verdict === "OK" ? t("No intervention") : testResult.event === "UserPromptSubmit" ? t("Block") : testResult.result.tool_action === "deny" ? t("Deny") : t("Ask")}</Badge></div>
            <p className="break-words text-sm">{testResult.result.reason}</p>
            <p className="break-words font-mono text-xs text-muted-foreground">{testResult.result.model_used} · {testResult.result.latency_ms} ms</p>
          </div> : null}
        </CardContent>
      </Card>
    </div>
  );
}
