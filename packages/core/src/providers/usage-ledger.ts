import { fetchWithSystemProxy } from "@ccr/core/proxy/system-proxy-fetch";

const maxResponseBytes = 64 * 1024;

// Resolve the token only in the gateway process and only for the pinned Worker.
// Do not include it in provider settings, browser requests, or provider inference.
export async function fetchUsageLedger(endpoint: string): Promise<unknown> {
  let origin: URL, url: URL;
  try {
    origin = new URL(process.env.CCR_USAGE_LEDGER_ORIGIN ?? "");
    url = new URL(endpoint);
    if (origin.protocol !== "https:" || origin.href !== `${origin.origin}/` ||
        url.origin !== origin.origin || url.href !== `${url.origin}${url.pathname}` ||
        !/^\/usage(?:\/[a-z0-9-]+)?$/.test(url.pathname)) throw new Error();
  } catch {
    throw new Error("Usage ledger URL does not match the server's configured HTTPS ledger origin.");
  }
  const token = process.env.CCR_USAGE_LEDGER_READ_TOKEN;
  if (!token || !/^[\x21-\x7e]{1,4096}$/.test(token)) {
    throw new Error("Usage ledger reader is not configured on the server.");
  }
  try {
    const response = await fetchWithSystemProxy(url, {
      method: "GET",
      redirect: "error",
      signal: AbortSignal.timeout(20_000),
      headers: { accept: "application/json", "x-ledger-token": token }
    });
    if (!response.ok || !/^application\/json(?:\s*;|$)/i.test(response.headers.get("content-type") ?? "") || !response.body) {
      if (response.body) void response.body.cancel().catch(() => {});
      throw new Error();
    }
    const reader = response.body.getReader();
    const decoder = new TextDecoder("utf-8", { fatal: true });
    let text = "", bytes = 0, done = false;
    try {
      while (!done) {
        const result = await reader.read();
        done = result.done;
        if (result.done) break;
        bytes += result.value.byteLength;
        if (bytes > maxResponseBytes) throw new Error();
        text += decoder.decode(result.value, { stream: true });
      }
    } finally {
      if (!done) void reader.cancel().catch(() => {});
    }
    const payload: unknown = JSON.parse(text + decoder.decode());
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) throw new Error();
    return payload;
  } catch {
    throw new Error("Usage ledger request failed or returned an invalid response.");
  }
}
