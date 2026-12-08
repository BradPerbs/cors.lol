# cors.lol Proxy Engine (Go)

Unified, hardened CORS proxy edge service for `api.cors.lol` and `pro.cors.lol`.

## Features

- Per-user API keys stored as SHA-256 hashes in PostgreSQL with Redis cache and instant pub/sub revocation.
- Real client IP extraction from `X-Forwarded-For` when running behind trusted Traefik/Docker CIDRs.
- Strict SSRF defense: resolves DNS before dialing, blocks loopback, RFC1918, CGNAT, link-local, cloud metadata (`169.254.169.254`), and unsafe HTTP redirects.
- Abuse controls: honest `CorsLol-Proxy/2.0` User-Agent, `Via` and `X-Forwarded-For` forwarding, `Set-Cookie` stripping, configurable blocklist (`abuse_blocklist`), and structured JSON audit logs.
- Per-plan rate limits and response size caps (`Free`: 60 req/min, 1,000 req/day, 10 MB; `Pro`: 600 req/min burst, unlimited daily, 100 MB).
- Asynchronous 5-second usage batch flusher feeding the developer dashboard.

## Usage

Send an API key obtained from `https://cors.lol/register`:

```bash
curl -H "X-API-Key: clol_live_YOUR_API_KEY" \
  "https://api.cors.lol/?url=https://api.github.com/zen"
```

Or pass `?key=clol_live_YOUR_API_KEY` (or legacy `?token=`).

## Configuration

Copy `.env.example` and configure `DATABASE_URL` (required) and `REDIS_URL` (recommended for distributed rate limiting and instant cache invalidation).
