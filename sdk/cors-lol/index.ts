export interface CorsClientOptions {
  apiKey: string;
  baseUrl?: string;
  keyMode?: "header" | "query";
}

export function buildProxyUrl(
  targetUrl: string,
  options: Pick<CorsClientOptions, "baseUrl" | "apiKey" | "keyMode">
): string {
  const base = (options.baseUrl || "https://api.cors.lol").replace(/\/+$/, "");
  const params = new URLSearchParams();
  if (options.keyMode === "query") {
    params.set("key", options.apiKey);
  }
  params.set("url", targetUrl);
  return `${base}/?${params.toString()}`;
}

export function createCorsClient(options: CorsClientOptions) {
  const keyMode = options.keyMode || "header";
  const baseUrl = (options.baseUrl || "https://api.cors.lol").replace(/\/+$/, "");

  return {
    url(targetUrl: string): string {
      return buildProxyUrl(targetUrl, { apiKey: options.apiKey, baseUrl, keyMode });
    },

    async fetch(targetUrl: string, init: RequestInit = {}): Promise<Response> {
      const headers = new Headers(init.headers);
      if (keyMode === "header") {
        headers.set("X-API-Key", options.apiKey);
      }
      const proxiedUrl = buildProxyUrl(targetUrl, {
        apiKey: options.apiKey,
        baseUrl,
        keyMode,
      });
      return globalThis.fetch(proxiedUrl, {
        ...init,
        headers,
      });
    },
  };
}
