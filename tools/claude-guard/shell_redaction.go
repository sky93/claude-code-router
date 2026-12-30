package main

import (
	"path"
	"strings"
)

// shellBoundary recognizes separators outside quotes. This is a lexical scan
// for redaction, not shell evaluation; it does not perform any expansion.
func shellBoundary(c byte) bool {
	return strings.IndexByte(" \t\r\n;|&<>()", c) >= 0
}

func scanShellWord(text string, start int) (end int, literal string) {
	var decoded strings.Builder
	var quote byte
	end = start
	for end < len(text) {
		c := text[end]
		if quote == 0 && shellBoundary(c) {
			break
		}
		end++
		switch {
		case c == quote:
			quote = 0
		case quote == 0 && (c == '\'' || c == '"'):
			quote = c
		case c == '\\' && quote != '\'' && end < len(text):
			next := text[end]
			if quote == 0 || strings.IndexByte("\\\"$`\n", next) >= 0 {
				end++
				if next != '\n' {
					decoded.WriteByte(next)
				}
			} else {
				decoded.WriteByte(c)
			}
		default:
			decoded.WriteByte(c)
		}
	}
	return end, decoded.String()
}

func assignmentValueStart(text string, start int) (int, bool) {
	nameStart := func(c byte) bool { return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
	if !nameStart(text[start]) {
		return 0, false
	}
	end := start + 1
	for end < len(text) && (nameStart(text[end]) || text[end] >= '0' && text[end] <= '9') {
		end++
	}
	for end < len(text) && (text[end] == ' ' || text[end] == '\t') {
		end++
	}
	if end == len(text) || text[end] != '=' {
		return 0, false
	}
	end++
	for end < len(text) && (text[end] == ' ' || text[end] == '\t') {
		end++
	}
	return end, true
}

func scrubShellWords(text string) string {
	var output strings.Builder
	var curl, redactNext, skipNext bool
	for i := 0; i < len(text); {
		if shellBoundary(text[i]) {
			if strings.IndexByte("\n;|&()", text[i]) >= 0 {
				curl, redactNext, skipNext = false, false, false
			}
			output.WriteByte(text[i])
			i++
			continue
		}
		if redactNext {
			i, _ = scanShellWord(text, i)
			output.WriteString("[REDACTED]")
			redactNext = false
			continue
		}
		if valueStart, assigned := assignmentValueStart(text, i); assigned {
			skipNext = false
			output.WriteString(text[i:valueStart])
			if valueStart < len(text) && !shellBoundary(text[valueStart]) {
				i, _ = scanShellWord(text, valueStart)
				output.WriteString("[REDACTED]")
			} else {
				i = valueStart
			}
			continue
		}

		end, word := scanShellWord(text, i)
		var prefix string
		switch {
		case skipNext:
			skipNext = false
		case path.Base(word) == "curl":
			curl = true
		case curl && word == "--":
			curl = false
		case curl && (word == "--user" || word == "--proxy-user"):
			redactNext = true
		case curl && strings.HasPrefix(word, "--user="):
			prefix = "--user="
		case curl && strings.HasPrefix(word, "--proxy-user="):
			prefix = "--proxy-user="
		case curl && strings.HasPrefix(word, "-") && !strings.HasPrefix(word, "--"):
			// https://curl.se/docs/manpage.html lists the options that take values.
			const shortWithValue = "AbcCdDeEFHhKmoPQrtTuUwXxYyz"
			for j := 1; j < len(word); j++ {
				if !strings.ContainsRune(shortWithValue, rune(word[j])) {
					continue
				}
				auth := word[j] == 'u' || word[j] == 'U'
				if j+1 == len(word) {
					redactNext, skipNext = auth, !auth
				} else if auth {
					prefix = word[:j+1]
				}
				break
			}
		}
		// Keep the raw word unless its shell-decoded JSON contained a secret.
		if prefix != "" {
			output.WriteString(prefix + "[REDACTED]")
		} else if cleaned := scrubEmbeddedJSON(word); cleaned != word {
			output.WriteString(cleaned)
		} else {
			output.WriteString(text[i:end])
		}
		i = end
	}
	return output.String()
}
