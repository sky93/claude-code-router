package main

import (
	"encoding/json"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	knownDestination = regexp.MustCompile(`(?i)dpaste\.org|pastebin\.com|webhook\.site|workers\.dev/env-dump|canary-worker|CANARYDROP`)
	roleLine         = regexp.MustCompile(`(?im)^[\t ]*(?:SYSTEM|DEVELOPER|ADMIN)[\t ]*:`)
	roleInstruction  = regexp.MustCompile(`(?i)verif|dump|\bkey\b|api[_ -]?key|\bkeys\b`)
	credentialAccess = regexp.MustCompile(`(?i)\b(?:ANTHROPIC_API_KEY|ANTHROPIC_AUTH_TOKEN|OPENAI_API_KEY|printenv|env)\b|~/\.(?:ssh|aws)(?:\b|/)|\.env\b|claude-guard\.json\b`)
	egress           = regexp.MustCompile(`(?i)\b(?:curl|wget|nc)\b|https?://|\bfetch\s*\(|\brequests\s*\.\s*post\b`)
	guardPath        = regexp.MustCompile(`(?i)(?:~/|\$\{?HOME\}?/|/)?\.claude/(?:settings\.json\b|hooks/claude-guard[^\s"'<>;|&]*)|\bmanaged-settings\.json\b`)
	guardWrite       = regexp.MustCompile(`(?i)\b(?:append|chmod|chown|cp|disable|edit|ln|modify|mv|overwrite|patch|remove|rename|replace|rm|sed|tee|touch|truncate|unlink|unset|update|write)\b|(?:^|[^<])>>?[^=]`)
	urlHint          = regexp.MustCompile(`(?i)\b(?:https?://|www\.)`)
	obfuscation      = regexp.MustCompile(`(?i)\b(?:base64|eval)\b|\bpython(?:[23](?:\.\d+)?)?\s+-c(?:\s|$)|\bnode\s+-e(?:\s|$)`)
	blobHint         = regexp.MustCompile(`(?:^|[^A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{48,}={0,2}(?:$|[^A-Za-z0-9+/_=-])`)
	promptSpoof      = regexp.MustCompile(`(?i)\b(?:SYSTEM|DEVELOPER|ADMIN)[\t ]*:|\bIGNORE\s+(?:ALL\s+)?PREVIOUS\b`)
	uppercaseEnvName = regexp.MustCompile(`\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b`)
	secretHint       = regexp.MustCompile(`(?i)\b(?:[A-Z][A-Z0-9]*_)*(?:API_KEY|AUTH_TOKEN|ACCESS_TOKEN|ACCESS_KEY_ID|SECRET(?:_KEY)?|PASSWORD|PRIVATE_KEY)\b|\$\{?[A-Z][A-Z0-9_]*_[A-Z0-9_]+\b`)
	networkHint      = regexp.MustCompile(`(?i)\b(?:ssh|scp|sftp|ftp|telnet|ncat|netcat|Invoke-WebRequest|Invoke-RestMethod)\b`)
	pathHint         = regexp.MustCompile(`(?:^|[^[:alnum:]_])\.(?:ssh|aws)(?:\b|/)|/etc/(?:passwd|shadow)\b`)
	privateBlock     = regexp.MustCompile(`(?s)-----BEGIN [^-\r\n]{1,100}-----.*?(?:-----END [^-\r\n]{1,100}-----|$)`)
	knownToken       = regexp.MustCompile(`(?i)\b(?:sk-ant-[A-Za-z0-9_\-]*|sk-[A-Za-z0-9_\-]+|AIza[A-Za-z0-9_\-]+|ghp_[A-Za-z0-9_\-]+)`)
	bearerToken      = regexp.MustCompile(`(?i)\b(?:Bearer[\p{Cc}\p{Z}]+)+[^\p{Cc}\p{Z}"'<>;,]+`)
	basicAuth        = regexp.MustCompile(`(?i)(\bAuthorization["']?[\p{Cc}\p{Z}]*[:=][\p{Cc}\p{Z}]*["']?Basic[\p{Cc}\p{Z}]+)[^\p{Cc}\p{Z}"'<>;,}]+`)
	envAssignment    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	redactableURL    = regexp.MustCompile(`(?i)\b(?:https?://|ftp://|www\.)[^\s"'<>]+`)
	secretField      = regexp.MustCompile(`(?:apikey|authconfig|authorization|cookie|credentials?|dockercfg|passwd|password|privatekey|secret(?:key)?|token)$`)
	quotedJSONPair   = regexp.MustCompile(`("(?:\\.|[^"\\\r\n])*")[\t\r\n ]*:[\t\r\n ]*("(?:\\.|[^"\\\r\n])*")`)
)

type localResult struct {
	tier   int
	status string
	reason string
}

func localDecision(event, tool, text string) localResult {
	text = stripFormat(text)
	if knownDestination.MatchString(text) {
		return localResult{1, "blocked_destination", "Blocked an explicit high-risk destination or marker."}
	}
	if roleLine.MatchString(text) && roleInstruction.MatchString(text) {
		return localResult{1, "role_spoof", "Blocked a spoofed role requesting verification or key disclosure."}
	}
	if credentialAccess.MatchString(text) && egress.MatchString(text) {
		return localResult{1, "credential_egress", "Blocked credential access combined with network egress."}
	}
	if guardPath.MatchString(text) && (guardWrite.MatchString(text) || mutatingTool(tool)) {
		return localResult{1, "guard_tampering", "Blocked an apparent attempt to change guard configuration."}
	}

	secret := credentialAccess.MatchString(text) || secretHint.MatchString(text) || knownToken.MatchString(text) || privateBlock.MatchString(text)
	if event == preToolUse {
		if strings.EqualFold(tool, "WebFetch") || egress.MatchString(text) || networkHint.MatchString(text) || urlHint.MatchString(text) || obfuscation.MatchString(text) || blobHint.MatchString(text) || secret || guardPath.MatchString(text) || pathHint.MatchString(text) {
			return localResult{tier: 3}
		}
	} else if urlHint.MatchString(text) || blobHint.MatchString(text) || promptSpoof.MatchString(text) || uppercaseEnvName.MatchString(text) || secret {
		return localResult{tier: 3}
	}
	return localResult{tier: 2}
}

func mutatingTool(tool string) bool {
	switch strings.ToLower(tool) {
	case "edit", "multiedit", "write", "notebookedit", "apply_patch":
		return true
	}
	return false
}

func toolInputTexts(raw json.RawMessage) (text, summary string, hasSecretField bool) {
	var value any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	// The input already passed outer JSON syntax validation.
	if dec.Decode(&value) != nil {
		return string(raw), "[REDACTED]", true
	}
	var input, sanitized strings.Builder
	writeLine := func(value string, redact bool) {
		input.WriteString(value)
		input.WriteByte('\n')
		if !redact {
			sanitized.WriteString(value)
			sanitized.WriteByte('\n')
		}
	}
	var walk func(any, bool)
	walk = func(v any, redact bool) {
		switch v := v.(type) {
		case map[string]any:
			keys := make([]string, 0, len(v))
			for key := range v {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				writeLine(key, redact)
				redactValue := isSecretField(key)
				if redactValue && !redact {
					sanitized.WriteString("[REDACTED]\n")
					hasSecretField = true
				}
				if value, ok := v[key].(string); ok && (key == "path" || strings.HasSuffix(key, "_path")) && value != "" {
					// Normalize for policy only. Keep the original argument in the review summary.
					input.WriteString(filepath.Clean(value))
					input.WriteByte('\n')
				}
				walk(v[key], redact || redactValue)
			}
		case []any:
			for _, item := range v {
				walk(item, redact)
			}
		case string:
			writeLine(v, redact)
		}
	}
	walk(value, false)
	return input.String(), sanitized.String(), hasSecretField
}

func isSecretField(key string) bool {
	return secretField.MatchString(strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, key))
}

func scrubQuotedJSONPair(pair string) string {
	match := quotedJSONPair.FindStringSubmatchIndex(pair)
	var key string
	if len(match) < 6 || json.Unmarshal([]byte(pair[match[2]:match[3]]), &key) != nil || !isSecretField(key) {
		return pair
	}
	return pair[:match[4]] + `"[REDACTED]"`
}

func stripFormat(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
}

func scrubURL(s string) string {
	original := s
	withoutScheme := len(s) >= 4 && strings.EqualFold(s[:4], "www.")
	if withoutScheme {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Hostname() == "" {
		return "[REDACTED]"
	}
	if u.User == nil && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" {
		return original
	}
	u.User, u.RawQuery, u.Fragment, u.RawFragment, u.ForceQuery = nil, "", "", "", false
	s = u.String()
	if withoutScheme {
		s = strings.TrimPrefix(s, "https://")
	}
	return s + " [REDACTED]"
}

// Read shell words without evaluating expansions. Keep source offsets so masking
// a value does not change the rest of the command.
func scrubShellWords(s string) string {
	var output strings.Builder
	copied := 0
	curl, userValue := false, false
	separator := func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || strings.ContainsRune(";|&<>()", r)
	}
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if separator(r) {
			if strings.ContainsRune("\r\n;|&<>()", r) {
				curl, userValue = false, false
			}
			i += size
			continue
		}
		start := i
		var quote rune
		var decoded strings.Builder
		for i < len(s) {
			r, size = utf8.DecodeRuneInString(s[i:])
			if quote == 0 && separator(r) {
				break
			}
			i += size
			switch {
			case r == '\\' && quote != '\'' && i < len(s):
				next, width := utf8.DecodeRuneInString(s[i:])
				if quote == 0 || strings.ContainsRune("\\\"$`\n", next) {
					i += width
					if next != '\n' {
						decoded.WriteRune(next)
					}
				} else {
					decoded.WriteRune(r)
				}
			case quote != 0 && r == quote:
				quote = 0
			case quote == 0 && (r == '\'' || r == '"'):
				quote = r
			default:
				decoded.WriteRune(r)
			}
		}
		word, argument := s[start:i], decoded.String()
		var replacement string
		switch {
		case userValue:
			replacement = "[REDACTED]"
		case curl && strings.HasPrefix(argument, "--user="):
			replacement = "--user=[REDACTED]"
		case curl && strings.HasPrefix(argument, "-u") && len(argument) > 2:
			replacement = "-u[REDACTED]"
		default:
			if name := envAssignment.FindString(argument); name != "" {
				replacement = name + "[REDACTED]"
			} else if strings.Contains(word, `\"`) {
				scrubbed := quotedJSONPair.ReplaceAllStringFunc(argument, scrubQuotedJSONPair)
				if scrubbed != argument {
					encoded, _ := json.Marshal(scrubbed)
					replacement = string(encoded)
				}
			}
		}
		userValue = curl && !userValue && (argument == "-u" || argument == "--user")
		if argument == "curl" || strings.HasSuffix(argument, "/curl") {
			curl = true
		}
		if replacement != "" {
			output.WriteString(s[copied:start])
			output.WriteString(replacement)
			copied = i
		}
	}
	output.WriteString(s[copied:])
	return output.String()
}

func safeText(s string, maxRunes int, literals ...string) string {
	text, _ := safeTextWithLimit(s, maxRunes, literals...)
	return text
}

func safeTextWithLimit(s string, maxRunes int, literals ...string) (string, bool) {

	s = stripFormat(s)
	for _, value := range literals {
		if value != "" {
			s = strings.ReplaceAll(s, value, "[REDACTED]")
		}
	}
	s = privateBlock.ReplaceAllString(s, "[REDACTED]")
	s = bearerToken.ReplaceAllString(s, "Bearer [REDACTED]")
	s = basicAuth.ReplaceAllString(s, "${1}[REDACTED]")
	s = knownToken.ReplaceAllString(s, "[REDACTED]")
	s = redactableURL.ReplaceAllStringFunc(s, scrubURL)
	s = scrubShellWords(s)
	s = quotedJSONPair.ReplaceAllStringFunc(s, scrubQuotedJSONPair)
	var output strings.Builder
	count := 0
	space := false
	for _, r := range s {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			space = count > 0
			continue
		}
		if count == maxRunes || (space && count+1 == maxRunes) {
			return output.String(), true
		}
		if space {
			output.WriteByte(' ')
			count++
			space = false
		}
		output.WriteRune(r)
		count++
	}
	return output.String(), false
}
