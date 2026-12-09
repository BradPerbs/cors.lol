export class CorsLolError extends Error {
    status;
    code;
    retryAfter;
    constructor(message, status, code, retryAfter) {
        super(message);
        this.name = "CorsLolError";
        this.status = status;
        this.code = code;
        this.retryAfter = retryAfter;
    }
}
/** Returns a server-side secret placeholder such as {{OPENAI_KEY}}. */
export function secret(name) {
    const normalized = name.trim().toUpperCase();
    if (!/^[A-Z][A-Z0-9_]{0,63}$/.test(normalized)) {
        throw new Error(`Invalid secret name "${name}"`);
    }
    return `{{${normalized}}}`;
}
export function buildProxyUrl(targetUrl, options) {
    const base = (options.baseUrl || "https://api.cors.lol").replace(/\/+$/, "");
    if (options.urlMode === "path") {
        return `${base}/${targetUrl}`;
    }
    const params = new URLSearchParams();
    if (options.keyMode === "query") {
        params.set("key", options.apiKey);
    }
    params.set("url", targetUrl);
    return `${base}/?${params.toString()}`;
}
export function createCorsClient(options) {
    const keyMode = options.keyMode || "header";
    const urlMode = options.urlMode || "query";
    const baseUrl = (options.baseUrl || "https://api.cors.lol").replace(/\/+$/, "");
    return {
        url(targetUrl) {
            return buildProxyUrl(targetUrl, { apiKey: options.apiKey, baseUrl, keyMode, urlMode });
        },
        secret,
        async fetch(targetUrl, init = {}) {
            const { corsHeaders, cache, fetchCache, format, extract, callback, iframe, stream, image, ...fetchInit } = init;
            const headers = new Headers(fetchInit.headers);
            if (keyMode === "header" || urlMode === "path") {
                headers.set("X-API-Key", options.apiKey);
            }
            if (corsHeaders && Object.keys(corsHeaders).length > 0) {
                headers.set("X-Cors-Headers", JSON.stringify(corsHeaders));
            }
            if (cache)
                headers.set("X-Cors-Cache", cache);
            if (format)
                headers.set("X-Cors-Format", format);
            if (extract)
                headers.set("X-Cors-Extract", extract);
            if (callback)
                headers.set("X-Cors-Callback", callback);
            if (iframe)
                headers.set("X-Cors-Iframe", "1");
            if (stream)
                headers.set("X-Cors-Stream", "1");
            if (image?.width)
                headers.set("X-Cors-Image-Width", String(image.width));
            if (image?.height)
                headers.set("X-Cors-Image-Height", String(image.height));
            if (image?.fit)
                headers.set("X-Cors-Image-Fit", image.fit);
            if (image?.format)
                headers.set("X-Cors-Image-Format", image.format);
            if (image?.quality)
                headers.set("X-Cors-Image-Quality", String(image.quality));
            const proxiedUrl = buildProxyUrl(targetUrl, {
                apiKey: options.apiKey,
                baseUrl,
                keyMode: urlMode === "path" ? "header" : keyMode,
                urlMode,
            });
            const response = await globalThis.fetch(proxiedUrl, {
                ...fetchInit,
                ...(fetchCache ? { cache: fetchCache } : {}),
                headers,
            });
            if (!response.ok && response.headers.get("X-Cors-Proxy") === "cors.lol") {
                const clone = response.clone();
                const ct = clone.headers.get("content-type") || "";
                if (ct.includes("application/json")) {
                    try {
                        const payload = (await clone.json());
                        if (payload.error && payload.message) {
                            const ra = clone.headers.get("Retry-After");
                            throw new CorsLolError(payload.message, response.status, payload.error, ra ? Number(ra) : undefined);
                        }
                    }
                    catch (err) {
                        if (err instanceof CorsLolError)
                            throw err;
                    }
                }
            }
            return response;
        },
    };
}
