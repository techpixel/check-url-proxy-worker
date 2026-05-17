# horizons-url-check

Cloudflare Worker that performs isolated URL-reachability checks for the Horizons (Hack Club) NestJS backend. Keeps SSRF blast radius off the backend's VPC by fetching all user-submitted URLs from Cloudflare's edge runtime.

## Setup

Install dependencies:

```sh
npm install
```

Set the shared bearer secret (the backend will send this as `Authorization: Bearer <SHARED_SECRET>`):

```sh
npx wrangler secret put SHARED_SECRET
```

Deploy:

```sh
npm run deploy
```

## Backend configuration

After deploying, set the following env vars on the NestJS backend:

- `URL_CHECK_WORKER_URL` — the deployed Worker URL (e.g. `https://horizons-url-check.<account>.workers.dev`)
- `URL_CHECK_WORKER_SECRET` — the same value passed to `wrangler secret put SHARED_SECRET`
