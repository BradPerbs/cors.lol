export interface CorsClientOptions {
    apiKey: string;
    baseUrl?: string;
    keyMode?: "header" | "query";
    urlMode?: "query" | "path";
}
export interface CorsImageOptions {
    width?: number;
    height?: number;
    fit?: "contain" | "cover";
    format?: "jpeg" | "png";
    quality?: number;
}
export interface CorsFetchOptions extends Omit<RequestInit, "cache"> {
    /** Override forbidden or custom upstream headers via X-Cors-Headers. */
    corsHeaders?: Record<string, string>;
    /** Cache GET/HEAD responses on Cors.lol (e.g. "60s", "5m", "1h"). */
    cache?: string;
    /** Optional native Fetch API RequestCache mode. */
    fetchCache?: RequestCache;
    /** Convert CSV, RSS, Atom, or XML responses to JSON. */
    format?: "json";
    /** Extract HTML elements matching a CSS selector as JSON. */
    extract?: string;
    /** Wrap JSON response in a JSONP callback. */
    callback?: string;
    /** Strip X-Frame-Options and CSP frame-ancestors headers. */
    iframe?: boolean;
    /** Enable Server-Sent Events / chunked streaming passthrough. */
    stream?: boolean;
    /** Resize or convert remote images on the fly. */
    image?: CorsImageOptions;
}
export declare class CorsLolError extends Error {
    readonly status: number;
    readonly code: string;
    readonly retryAfter?: number;
    constructor(message: string, status: number, code: string, retryAfter?: number);
}
/** Returns a server-side secret placeholder such as {{OPENAI_KEY}}. */
export declare function secret(name: string): string;
export declare function buildProxyUrl(targetUrl: string, options: Pick<CorsClientOptions, "baseUrl" | "apiKey" | "keyMode" | "urlMode">): string;
export declare function createCorsClient(options: CorsClientOptions): {
    url(targetUrl: string): string;
    secret: typeof secret;
    fetch(targetUrl: string, init?: CorsFetchOptions): Promise<Response>;
};
