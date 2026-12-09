# CORS.lol — Fast, Open-Source Go CORS Proxy

![cors.lol](https://raw.githubusercontent.com/BradPerbs/cors.lol/main/assets/corsbanner.png)

[![Website](https://img.shields.io/badge/Website-cors.lol-26b1ff)](https://cors.lol)
[![Docs](https://img.shields.io/badge/Docs-cors.lol%2Fdocs-165bfe)](https://cors.lol/docs)
[![CORS Tester](https://img.shields.io/badge/Tool-Online%20CORS%20Tester-10b981)](https://cors.lol/tools/cors-tester)
[![Go 1.22+](https://img.shields.io/badge/Go-1.22+-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-zinc.svg)](https://cors.lol/terms)

**CORS.lol** is a fast, open-source Go CORS proxy platform built for developers who need reliable cross-origin API requests in development and production — with personal SHA-256 API keys, per-key origin allowlists, DNS-level SSRF protection, and real-time usage analytics.

> **Hosted & Free to Start:** Get 3 personal API keys free at [cors.lol/register](https://cors.lol/register) (60 req/min, 1,000 req/day, 10 MB max response) — or unlock **Lifetime Pro once for $35** (600 req/min burst, unlimited daily requests, 100 MB max response, up to 25 keys). No recurring monthly subscription.

---

## Quick Comparison (2026)

| Feature | **CORS.lol** | Corsfix | Corsproxy.io | CORS Anywhere |
| --- | --- | --- | --- | --- |
| **Open Source** | Yes (Go, MIT) | Yes | No (closed-source) | Yes (Node.js, MIT) |
| **Free Tier** | 3 keys · 60 req/min · 1,000 req/day · 10 MB | 60 req/min · 100 MB/mo prod | Free tier with API key | Temporary manual unlock |
| **Paid Pricing** | **$35 one-time Lifetime Pro** | Monthly subscription | Monthly subscription | Self-host only |
| **Origin Allowlists** | Included on Free & Pro | Included | Paid tiers | Global env var only |
| **DNS-Level SSRF Defense** | Built-in pre-dial IP validation | Yes | Unknown | Basic |
| **Real-Time Analytics Dashboard** | Included | Included | Paid tiers | None |
| **Self-Hosting** | Yes (`docker compose up`) | Yes | No | Yes |

---

## Quickstart (Hosted Proxy)

1. Create a free account at [https://cors.lol/register](https://cors.lol/register) to receive your personal API key (`clol_live_...`).
2. Prepend `https://api.cors.lol/?url=` to any URL-encoded target endpoint and pass your key via `X-API-Key` (recommended) or `?key=`.

### JavaScript Fetch

```js
const target = "https://api.github.com/repos/BradPerbs/cors.lol";
const res = await fetch(
  "https://api.cors.lol/?url=" + encodeURIComponent(target),
  {
    headers: {
      "X-API-Key": "clol_live_YOUR_API_KEY",
    },
  }
);
const data = await res.json();
console.log(data);
```

### Axios

```js
import axios from "axios";

const corsApi = axios.create({
  baseURL: "https://api.cors.lol/",
  headers: { "X-API-Key": "clol_live_YOUR_API_KEY" },
});

const { data } = await corsApi.get("/", {
  params: { url: "https://api.github.com/zen" },
});
```

### cURL

```bash
curl -H "X-API-Key: clol_live_YOUR_API_KEY" \
  "https://api.cors.lol/?url=https://api.github.com/zen"
```

### TypeScript SDK (`sdk/cors-lol`)

A zero-dependency TypeScript helper is included in [`sdk/cors-lol`](./sdk/cors-lol):

```ts
import { createCorsClient } from "./sdk/cors-lol";

const cors = createCorsClient({ apiKey: "clol_live_YOUR_API_KEY" });
const res = await cors.fetch("https://api.github.com/zen");
console.log(await res.text());
```

---

## Core Architecture & Security

- **Personal SHA-256 API Keys**: Keys are hashed with SHA-256 in PostgreSQL, cached in Redis, and invalidated immediately via Redis pub/sub on rotate, edit, or revoke.
- **Per-Key Origin Allowlists**: Lock any key to exact origins (`https://app.example.com`) or wildcard subdomains (`*.example.com`) in the dashboard.
- **Pre-Dial DNS SSRF Protection**: Resolves hostnames inside a custom Go `DialContext`, blocks loopback (`127.0.0.0/8`, `::1`), RFC1918 private networks, CGNAT (`100.64.0.0/10`), link-local / cloud metadata (`169.254.169.254`), non-80/443 ports, and unsafe HTTP redirects.
- **Real Client IP Extraction**: Parses `X-Forwarded-For` safely behind configured `TRUSTED_PROXY_CIDRS` (Traefik, Cloudflare, Docker bridge).
- **Abuse Controls**: Honest `CorsLol-Proxy/2.0` User-Agent, `Via` forwarding, `Set-Cookie` stripping, database-backed `abuse_blocklist`, and structured JSON logs.
- **Asynchronous Usage Tracking**: 5-second batched flushes to PostgreSQL powering real-time request, bandwidth, and status-code charts.

---

## Self-Hosting with Docker Compose

Run the full Go proxy stack (Go proxy + PostgreSQL 16 + Redis 7) in one command:

```bash
git clone https://github.com/BradPerbs/cors.lol.git
cd cors.lol
docker compose up -d --build
```

Check health:

```bash
curl http://localhost:3047/healthz
# {"db":"ok","redis":"ok","status":"ok"}
```

See [`.env.example`](./.env.example) for all rate-limit, timeout, and trusted-proxy configuration variables.

---

## Free Developer Tools & Docs

- **Documentation & 10 Framework Examples:** [https://cors.lol/docs](https://cors.lol/docs)
- **Online CORS Tester & Preflight Debugger:** [https://cors.lol/tools/cors-tester](https://cors.lol/tools/cors-tester)
- **CORS Header Config Generator (Nginx, Traefik, Express, FastAPI, Go, Next.js):** [https://cors.lol/tools/cors-header-generator](https://cors.lol/tools/cors-header-generator)
- **CORS Proxy Comparisons:** [https://cors.lol/alternatives](https://cors.lol/alternatives)
- **AI / LLM Index:** [https://cors.lol/llms.txt](https://cors.lol/llms.txt)

---

## Sponsors

[![Cloudblast.io - Cloud VM Hosting](https://cloudblast.io/_nuxt/logo-icon.DmhfkCLY.svg)](https://cloudblast.io)

## License

This project is licensed under the MIT License.
