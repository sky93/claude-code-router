package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	preToolUse       = "PreToolUse"
	userPromptSubmit = "UserPromptSubmit"
	maxHookInput     = 1 << 20
)

type hookInput struct {
	Event     string          `json:"hook_event_name"`
	CWD       string          `json:"cwd"`
	ToolName  string          `json:"tool_name"`
	ToolInput json.RawMessage `json:"tool_input"`
	Prompt    *string         `json:"prompt"`
}

type preToolOutput struct {
	Event    string `json:"hookEventName"`
	Decision string `json:"permissionDecision"`
	Reason   string `json:"permissionDecisionReason"`
}

func knownEvent(event string) bool { return event == preToolUse || event == userPromptSubmit }

func emit(out io.Writer, event, decision, reason string) int {
	var result any
	if event == preToolUse {
		result = struct {
			Output preToolOutput `json:"hookSpecificOutput"`
		}{preToolOutput{event, decision, reason}}
	} else {
		result = struct {
			Decision string `json:"decision"`
			Reason   string `json:"reason"`
		}{"block", reason}
	}
	if json.NewEncoder(out).Encode(result) != nil {
		return 2
	}
	return 0
}

func run(args []string, in io.Reader, out, stderr io.Writer, home string) int {
	flags := flag.NewFlagSet("claude-guard", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	expected := flags.String("event", "", "PreToolUse or UserPromptSubmit")
	if flags.Parse(args) != nil || flags.NArg() != 0 || (*expected != "" && !knownEvent(*expected)) {
		fmt.Fprintln(stderr, "usage: claude-guard [-event PreToolUse|UserPromptSubmit]")
		return 2
	}

	audit := func(rec auditRecord) {
		if home == "" || appendAudit(filepath.Join(home, ".claude", "hooks", "claude-guard.log"), rec) != nil {
			fmt.Fprintln(stderr, "claude-guard: audit unavailable")
		}
	}
	input := hookInput{}
	err := readJSON(in, maxHookInput, &input)
	event := *expected
	if event == "" && err == nil && knownEvent(input.Event) {
		event = input.Event
	}
	if !knownEvent(event) {
		fmt.Fprintln(stderr, "claude-guard: cannot identify hook event; configure -event")
		return 2
	}

	cautious := func(reason string) int {
		return emit(out, event, "ask", "[Guardrail] "+reason)
	}
	if err != nil || input.Event != event || !validHookInput(input) {
		audit(auditRecord{Event: event, Tier: 3, Decision: auditDecision(event, "ask"), Status: "invalid_input"})
		return cautious("Invalid hook input; review before proceeding.")
	}

	var text, safeInput string
	var hasSecretField bool
	if event == preToolUse {
		text, safeInput, hasSecretField = toolInputTexts(input.ToolInput)
	} else {
		text, safeInput = *input.Prompt, *input.Prompt
	}
	local := localDecision(event, input.ToolName, text)
	if local.tier == 2 && !hasSecretField {
		return 0
	}

	var cfg config
	var cfgErr error
	if home == "" {
		cfgErr = errors.New("home unavailable")
	} else {
		cfg, cfgErr = loadConfig(filepath.Join(home, ".claude", "hooks", "claude-guard.json"))
	}
	// Avoid writing literal working directory paths even when the input repeats
	// the path inside a command or prompt.
	redactions := []string{cfg.APIKey, input.CWD}
	if home != "" && home != input.CWD {
		redactions = append(redactions, home)
	}
	tool, truncatedTool := safeTextWithLimit(input.ToolName, 100, redactions...)
	summary, truncatedSummary := safeTextWithLimit(safeInput, 2000, redactions...)
	if local.tier == 1 {
		audit(auditRecord{Event: event, Tier: 1, Decision: auditDecision(event, "deny"), Status: local.status, ToolName: tool, Summary: summary})
		return emit(out, event, "deny", "[Guardrail] "+local.reason)
	}

	rec := auditRecord{Event: event, Tier: 3, Decision: auditDecision(event, "ask"), ToolName: tool, Summary: summary}
	if truncatedTool || truncatedSummary {
		rec.Status = "summary_truncated"
		audit(rec)
		return cautious("Review input is too long to classify completely; review before proceeding.")
	}
	if cfgErr != nil {
		rec.Status = "config_unavailable"
		audit(rec)
		return cautious("Review configuration unavailable; review before proceeding.")
	}
	cwd := ""
	if input.CWD != "" {
		cwd = "[REDACTED]"
	}
	result, err := review(cfg, reviewRequest{event, tool, cwd, summary})
	if err != nil {
		rec.Status = "review_unavailable"
		audit(rec)
		return cautious("Classifier unavailable or returned an invalid response; review before proceeding.")
	}
	rec.Status, rec.Risk = result.Verdict, result.Risk
	rec.ModelUsed = safeText(result.ModelUsed, 100, redactions...)
	rec.LatencyMS = result.LatencyMS
	if result.Verdict == "OK" {
		rec.Decision = "silent"
		audit(rec)
		return 0
	}
	decision := "ask"
	if event == preToolUse && result.Verdict == "SUSPICIOUS" && result.ToolAction == "deny" {
		decision = "deny"
	}
	rec.Decision = auditDecision(event, decision)
	audit(rec)
	return emit(out, event, decision, fmt.Sprintf("[Guardrail:%s %s/%s] %s", rec.ModelUsed, result.Verdict, result.Risk, safeText(result.Reason, 1000, redactions...)))
}

func validHookInput(input hookInput) bool {
	if input.Event == preToolUse {
		return strings.TrimSpace(input.ToolName) != "" && len(input.ToolInput) > 0 && input.ToolInput[0] == '{'
	}
	return input.Prompt != nil
}

func auditDecision(event, decision string) string {
	if event == userPromptSubmit {
		return "block"
	}
	return decision
}

type auditRecord struct {
	Time      string `json:"timestamp"`
	Event     string `json:"event"`
	Tier      int    `json:"tier"`
	Decision  string `json:"decision"`
	Status    string `json:"status"`
	ToolName  string `json:"tool_name,omitempty"`
	Summary   string `json:"summary,omitempty"`
	Risk      string `json:"risk,omitempty"`
	ModelUsed string `json:"model_used,omitempty"`
	LatencyMS int64  `json:"latency_ms,omitempty"`
}

func appendAudit(path string, rec auditRecord) error {
	file, err := openPrivateRegular(path, true)
	if err != nil {
		return err
	}
	defer file.Close()
	rec.Time = time.Now().UTC().Format(time.RFC3339Nano)
	return json.NewEncoder(file).Encode(rec)
}

func main() {
	home, _ := os.UserHomeDir()
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, home))
}
