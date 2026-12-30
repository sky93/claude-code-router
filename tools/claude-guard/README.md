# Claude Code guardrail for CCR v3

Start with the command hook on a test profile. The hook can deny a clear local violation, ask for a human decision, or stay silent and leave the normal Claude Code policy in place. A reviewer returning `OK` never grants permission. Keep the Claude Code sandbox, a narrow network allowlist, and normal user approvals enabled.

## Configure CCR

Build and run this CCR checkout. Merge this block into its top-level app config (not into a Desktop bootstrap policy or a router rule):

```json
{
  "guardrail": {
    "enabled": true,
    "timeout_ms": 4000,
    "models": ["provider-a/gpt-sol", "provider-b/deepseek", "provider-c/gemini"],
    "max_summary_chars": 2000,
    "client_key_id": "claude-guard",
    "reviewer_instructions": "Also flag unexpected external uploads.",
    "suspicious_tool_action": "ask"
  }
}
```

You can manage these settings in **Setup → Guardrails**. The dashboard lets you select and reorder reviewers, inspect the locked system prompt, add supplemental instructions, and test a draft without saving it. Use a synthetic sample: a test calls the selected upstream reviewer and can incur inference costs. Never paste real credentials in the test or instructions.

For a `SUSPICIOUS` tool call, choose **Ask** (default) or **Deny**. Upgrade the Go binary on each client for it to honor **Deny**; older binaries still ask. `UNSURE` and failures always ask before a tool call and block prompt submission, `SUSPICIOUS` always blocks prompt submission, clear local violations always deny or block, and `OK` never changes normal permissions.

Replace the example selectors with enabled, configured `provider/model` pairs. CCR tries them in order using its own provider credentials and protocol conversion. Each attempt has its own deadline, including reading the model response. With three 4-second attempts, use a client timeout of about 13–14 seconds if you want to wait for the full chain; the 5-second example below favors a quicker ask/block on failure. Pick responsive reviewers that accept deterministic sampling. If a provider rejects the review request or sends an invalid verdict, CCR tries the next model, not the normal chat fallback chain.

For an existing SQLite-backed installation, update the active config using CCR's authenticated management `getConfig` and `saveConfig` operations: merge into the **current full config** (retain its revision), and pass `{ "applyProfile": false }` as the second `saveConfig` argument if you don't want CCR to reapply a client profile. The legacy JSON config is only a bootstrap source when no active stored config exists; editing it won't replace SQLite. Changing this block can restart the gateway. The routes use the CCR compatibility HTTP wrapper; removing the block lets CCR select its normal runtime mode again.

Create a separate CCR client key in API Keys, keep the existing primary key, and set `client_key_id` to the new key's **ID**, not its display name or token. `claude-guard` is the default ID if omitted. The key must not also be the primary, a profile's inference key, or a provider credential. While the block is present, CCR's authenticated gateway routes reserve that secondary key for guardrail review. To change the dedicated key ID or remove the policy, revoke the old key in API Keys first so it cannot become an ordinary gateway credential. If the gateway is remote, use HTTPS and consider setting a request limit on the dedicated key.

## Install on each Mac or Linux client

From this directory, with Go installed:

```sh
umask 077
mkdir -p "$HOME/.claude/hooks"
go test ./...
go build -trimpath -o "$HOME/.claude/hooks/claude-guard" .
```

Create `~/.claude/hooks/claude-guard.json` with `umask 077` and verify `chmod 600 ~/.claude/hooks/claude-guard.json`. Paste the **dedicated** token using an editor, not into shell history:

```json
{
  "ccr_url": "http://127.0.0.1:3456",
  "api_key": "REPLACE_WITH_DEDICATED_CCR_CLIENT_KEY",
  "timeout_ms": 5000
}
```

Use the gateway origin, not a dashboard URL or `/v1` suffix. Cleartext HTTP is accepted only on loopback; the client follows neither redirects nor environment proxies. It does not read `ANTHROPIC_API_KEY`. The config and audit must be regular files with exactly `0600` permissions. Audit is local JSONL at `~/.claude/hooks/claude-guard.log`, with decision metadata and a redacted snippet, never the full hook envelope or a response body. Protect, rotate, and expire the log as appropriate.

## Wire Claude Code

Merge the following into `~/.claude/settings.json` (preserve existing settings and hooks). For enforcement that a project can't edit, deploy as managed settings and protect the executable and config outside project control. Apply on each machine that actually executes Claude Code tools.

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|WebFetch|Edit|Write",
        "hooks": [
          {
            "type": "command",
            "command": "\"$HOME/.claude/hooks/claude-guard\" -event PreToolUse",
            "timeout": 17,
            "onFailure": "block"
          }
        ]
      }
    ],
    "UserPromptSubmit": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "\"$HOME/.claude/hooks/claude-guard\" -event UserPromptSubmit",
            "timeout": 17,
            "onFailure": "block"
          }
        ]
      }
    ]
  }
}
```

`Bash` also covers `Monitor` on compatible Claude Code versions. Test the matcher in your client and add an explicit `Monitor` match if needed. Add matchers for any MCP or other network-capable tools you want reviewed. The `-event` flags let the hook emit the correct ask/block response even if stdin is not valid JSON. `onFailure: "block"` is for supported Claude Code versions and protects against failure to run the binary itself; the running binary handles expected errors by emitting hook JSON. Keep Claude Code's outer timeout above the local client timeout.

## HTTP adapter and limits

`POST /v1/guardrail/claude-hook?event=PreToolUse` (or `?event=UserPromptSubmit`) accepts native hook JSON with the same dedicated bearer key. Include the event hint so CCR can fail safely even if it can't parse the body. Prefer the command hook: it classifies and redacts locally before sending anything, and can emit ask/block even when CCR is unreachable. The HTTP adapter sends raw hook input to CCR over the connection, and what the client does when that connection fails depends on its own hook failure policy.

When a gray-area summary exceeds the local or gateway limit after redaction, the hook asks or blocks rather than relying on a review of incomplete input. An over-limit summary is not sent to reviewer models.

This is defense in depth, not a shell sandbox or a gateway stream filter. It can't inspect traffic that doesn't go through these hooks, and pattern matching can't identify arbitrary secrets or everything a script will do after launch. Gray-area summaries leave the machine and may be seen by the configured reviewer providers. Use trusted providers and test with dummy secrets. CCR adds metadata-only `Guardrail` request entries when request logging is enabled; separately configured core raw traces may still retain the sanitized provider exchange. Disable body capture if you don't want that material retained on the server.
