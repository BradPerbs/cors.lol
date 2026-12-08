# `@cors-lol/client`

Zero-dependency TypeScript / JavaScript helper for calling cross-origin APIs through [CORS.lol](https://cors.lol).

## Usage

```ts
import { createCorsClient } from "./index";

const cors = createCorsClient({
  apiKey: "clol_live_YOUR_API_KEY",
});

const res = await cors.fetch("https://api.github.com/zen");
const text = await res.text();
console.log(text);
```

Get a free API key at [https://cors.lol/register](https://cors.lol/register) or read the full documentation at [https://cors.lol/docs](https://cors.lol/docs).
