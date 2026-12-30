package main

import (
	"encoding/json"
	"regexp"
	"strings"
)

func nextJSONQuote(text string, start int) int {
	for i := start; i < len(text); i++ {
		if text[i] == '\\' {
			i++
		} else if text[i] == '"' {
			return i
		}
	}
	return -1
}

func skipJSONSpace(text string, start int) int {
	for start < len(text) && strings.IndexByte(" \t\r\n", text[start]) >= 0 {
		start++
	}
	return start
}

func scrubEmbeddedJSON(text string) string {
	var out strings.Builder
	copied := 0
	for open := nextJSONQuote(text, 0); open >= 0; {
		close := nextJSONQuote(text, open+1)
		if close < 0 {
			break
		}
		field := text[open : close+1]
		open = close // This quote could open the next field.
		colon := skipJSONSpace(text, close+1)
		if colon == len(text) || text[colon] != ':' {
			continue
		}
		var key string
		if json.Unmarshal([]byte(field), &key) != nil || !isSecretField(key) {
			continue
		}
		start := skipJSONSpace(text, colon+1)
		out.WriteString(text[copied:start])
		out.WriteString(`"[REDACTED]"`)
		decoder := json.NewDecoder(strings.NewReader(text[start:]))
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			// A malformed sensitive value has no reliable end boundary.
			return out.String()
		}
		copied = start + int(decoder.InputOffset())
		open = nextJSONQuote(text, copied)
	}
	out.WriteString(text[copied:])
	return out.String()
}

var sensitiveHeader = regexp.MustCompile(`(?i)(^|[\s'"])((?:proxy-)?authorization|(?:set-)?cookie|(?:x-)?api-key|x-auth-token|x-access-token):[\t ]*`)
var basicScheme = regexp.MustCompile(`(?i)^basic[\t ]+`)

func scrubSensitiveHeaders(text string) string {
	var out strings.Builder
	copied := 0
	for _, match := range sensitiveHeader.FindAllStringSubmatchIndex(text, -1) {
		if match[0] < copied {
			continue
		}
		var quote byte
		if match[2] < match[3] && strings.ContainsRune("'\"", rune(text[match[2]])) {
			quote = text[match[2]]
		}
		start := match[1]
		if strings.HasSuffix(strings.ToLower(text[match[4]:match[5]]), "authorization") {
			if scheme := basicScheme.FindStringIndex(text[start:]); scheme != nil {
				start += scheme[1]
			}
		}
		end := start
		for end < len(text) && text[end] != '\r' && text[end] != '\n' && text[end] != quote {
			if quote == '"' && text[end] == '\\' && end+1 < len(text) && text[end+1] == '"' {
				end++
			}
			end++
		}
		out.WriteString(text[copied:start])
		out.WriteString("[REDACTED]")
		copied = end
	}
	out.WriteString(text[copied:])
	return out.String()
}
