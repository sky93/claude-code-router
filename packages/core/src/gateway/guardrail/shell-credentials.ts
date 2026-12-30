const mask = "[REDACTED]";
const header = /(^|[\s'"])((?:proxy-)?authorization|(?:set-)?cookie|(?:x-)?api-key|x-auth-token|x-access-token):[\t ]*/gi;

export function redactSensitiveHeaders(text: string): string {
  const parts: string[] = [];
  let copied = 0;
  header.lastIndex = 0;
  for (let match: RegExpExecArray | null; (match = header.exec(text));) {
    const quote = match[1] === "'" || match[1] === '"' ? match[1] : "";
    let start = header.lastIndex;
    if (/authorization$/i.test(match[2])) start += /^basic[\t ]+/i.exec(text.slice(start))?.[0].length ?? 0;
    let end = start;
    while (end < text.length && text[end] !== "\r" && text[end] !== "\n" && text[end] !== quote) {
      if (quote === '"' && text[end] === "\\" && text[end + 1] === '"') end++;
      end++;
    }
    parts.push(text.slice(copied, start), mask);
    copied = header.lastIndex = end;
  }
  return parts.length ? parts.join("") + text.slice(copied) : text;
}

// Short options taking a value, as listed by curl --help all.
const shortWithValue = "AbcCdDeEFHhKmoPQrtTuUwXxYyz";
const separator = /[\s;|&<>()]/;

export function redactCurlCredentials(text: string): string {
  const parts: string[] = [];
  let copied = 0;
  let options = false;
  let next: "mask" | "skip" | undefined;
  for (let i = 0; i < text.length;) {
    if (separator.test(text[i])) {
      if (/[\r\n;|&()]/.test(text[i])) { options = false; next = undefined; }
      i++;
      continue;
    }
    const start = i;
    let quote = "";
    let word = "";
    while (i < text.length && (quote || !separator.test(text[i]))) {
      const char = text[i++];
      if (char === "\\" && quote !== "'" && i < text.length && (!quote || /[\\"$`\n]/.test(text[i]))) {
        const escaped = text[i++];
        if (escaped !== "\n") word += escaped;
      } else if (quote ? char === quote : char === "'" || char === '"') {
        quote = quote ? "" : char;
      } else {
        word += char;
      }
    }
    let replacement: string | undefined;
    if (next) {
      if (next === "mask") replacement = mask;
      next = undefined;
    } else if (/(?:^|\/)curl$/i.test(word)) {
      options = true;
    } else if (options && word === "--") {
      options = false;
    } else if (options && /^--(?:proxy-)?user(?:=|$)/.test(word)) {
      const equals = word.indexOf("=");
      if (equals < 0) next = "mask";
      else replacement = word.slice(0, equals + 1) + mask;
    } else if (options && word.startsWith("-") && !word.startsWith("--")) {
      for (let option = 1; option < word.length; option++) {
        if (!shortWithValue.includes(word[option])) continue;
        const auth = word[option] === "u" || word[option] === "U";
        if (option + 1 === word.length) next = auth ? "mask" : "skip";
        else if (auth) replacement = word.slice(0, option + 1) + mask;
        break;
      }
    }
    if (replacement !== undefined) {
      parts.push(text.slice(copied, start), replacement);
      copied = i;
    }
  }
  return parts.length ? parts.join("") + text.slice(copied) : text;
}
