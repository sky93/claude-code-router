const sensitiveField = /(?:^|[^a-z0-9])(?:api[-_ ]?key|auth(?:orization)?|(?:access[-_ ]?)?token|password|secret|private[-_ ]?key|cookie|credentials?)(?:$|[^a-z0-9])/i;
const sensitiveSuffix = /(?:apikey|authconfig|authorization|cookie|credentials?|dockercfg|passwd|password|privatekey|secret(?:key)?|token)$/;
const assignmentName = /key|token|password|secret/i;
const whitespace = /\s/;
const horizontalSpace = /[\t ]/;
const shellDelimiter = /[\s;|&<>()]/;
const redacted = "[REDACTED]";

export function isSensitiveGuardrailField(key: string): boolean {
  return sensitiveField.test(key) || sensitiveSuffix.test(key.toLowerCase().replace(/[^\p{L}\p{N}]/gu, ""));
}

export function hasGuardrailSettingsPath(text: string): boolean {
  // Match common equivalent path spellings without altering the input used by other rules.
  const canonical = text.replace(/[/\\]+(?:\.[/\\]+)*/g, "/");
  return /(?:^|[^\w.-])\.claude\/(?:settings\.json\b|hooks\/claude-guard[^\s"']*)|\bmanaged-settings\.json\b/i.test(canonical);
}

export function redactGuardrailText(text: string, key = ""): string {
  const masked = (key ? text.replaceAll(key, redacted) : text)
    .replace(/-----BEGIN [^-\r\n]+-----[\s\S]*?(?:-----END [^-\r\n]+-----|$)/gi, redacted)
    .replace(/\b(?:Bearer\s+)+[^\s"'<>;,}]+/gi, redacted)
    .replace(/\b((?:proxy-)?authorization\s*:\s*basic\s+)[A-Za-z0-9+/_=-]+/gi, `$1${redacted}`)
    .replace(/\b(?:sk-(?:ant-)?|AIza|ghp_)[A-Za-z0-9_-]+/gi, redacted);

  const withoutJsonSecrets = redactQuotedFields(redactQuotedFields(masked, false), true);
  return redactShellWords(withoutJsonSecrets)
    .replace(/(https?:\/\/)[^\s/@]+@/gi, `$1${redacted}@`)
    .replace(/https?:\/\/[^\s"'<>`\\]+/gi, (url) => url.split(/[?#]/, 1)[0]);
}

type Quote = { start: number; end: number };

// Walk each slash run once. In shell-escaped JSON a structural quote is written
// as \"; a JSON-escaped quote inside such a string is written as \\\".
function nextQuote(text: string, from: number, shellEscaped: boolean): Quote | undefined {
  for (let i = from; i < text.length;) {
    if (text[i] === "\\") {
      const start = i++;
      while (text[i] === "\\") i++;
      if (text[i] === '"') {
        const slashes = i - start;
        if (shellEscaped ? slashes % 4 === 1 : slashes % 2 === 0) {
          return { start: shellEscaped ? i - 1 : i, end: i + 1 };
        }
        i++;
      }
    } else if (!shellEscaped && text[i] === '"') {
      return { start: i, end: i + 1 };
    } else {
      i++;
    }
  }
  return undefined;
}

function afterWhitespace(text: string, from: number, pattern = whitespace): number {
  while (from < text.length && pattern.test(text[from])) from++;
  return from;
}

function redactQuotedFields(text: string, shellEscaped: boolean): string {
  const chunks: string[] = [];
  let cursor = 0;
  let unchanged = 0;
  const delimiter = shellEscaped ? '\\"' : '"';
  while (cursor < text.length) {
    const opening = nextQuote(text, cursor, shellEscaped);
    if (!opening) break;
    const closing = nextQuote(text, opening.end, shellEscaped);
    if (!closing) break;
    cursor = closing.end;
    const colon = afterWhitespace(text, cursor);
    if (text[colon] !== ":") continue;
    const value = afterWhitespace(text, colon + 1);
    if (!text.startsWith(delimiter, value)) continue;

    const rawKey = text.slice(opening.end, closing.start);
    try {
      const innerKey = shellEscaped ? rawKey.replace(/\\([\\"$`])/g, "$1") : rawKey;
      if (!isSensitiveGuardrailField(JSON.parse(`"${innerKey}"`))) continue;
    } catch { continue; }

    const valueStart = value + delimiter.length;
    const valueEnd = nextQuote(text, valueStart, shellEscaped);
    chunks.push(text.slice(unchanged, valueStart), redacted);
    // No reliable closing boundary: withhold the remaining contents.
    if (!valueEnd) return chunks.join("");
    unchanged = valueEnd.start;
    cursor = valueEnd.end;
  }
  return chunks.length ? chunks.join("") + text.slice(unchanged) : text;
}

function endShellWord(text: string, from: number): number {
  let quote = "";
  while (from < text.length) {
    const char = text[from];
    if (char === "\\" && quote !== "'") {
      from = Math.min(from + 2, text.length);
      continue;
    }
    if (quote) {
      if (char === quote) quote = "";
    } else if (char === '"' || char === "'") {
      quote = char;
    } else if (shellDelimiter.test(char)) {
      break;
    }
    from++;
  }
  return from;
}

function redactShellWords(text: string): string {
  const hasCurl = /\bcurl\b/i.test(text);
  const candidate = /\b([A-Za-z_][A-Za-z0-9_]*)[\t ]*=|(?:^|[\s;|&()])(--user(?=[\s=])|-u(?!-))/g;
  const chunks: string[] = [];
  let unchanged = 0;
  for (let match: RegExpExecArray | null; (match = candidate.exec(text));) {
    if (match[1] ? !(assignmentName.test(match[1]) || isSensitiveGuardrailField(match[1])) : !hasCurl) continue;
    const offset = candidate.lastIndex;
    const value = match[1]
      ? afterWhitespace(text, offset, horizontalSpace)
      : afterWhitespace(text, text[offset] === "=" ? offset + 1 : offset);
    const end = endShellWord(text, value);
    if (end === value) continue;
    chunks.push(text.slice(unchanged, value), redacted);
    unchanged = end;
    candidate.lastIndex = end;
  }
  return chunks.length ? chunks.join("") + text.slice(unchanged) : text;
}
