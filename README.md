# ExposureMap Advisory

Marketing site and free domain security check for ExposureMap Advisory.

## What's here

- `src/app/page.tsx`: the home page (hero, risks, how it works, packages, about, contact)
- `src/components/DomainCheck.tsx`: the free check form and the results list
- `src/lib/checks.ts`: the checks themselves (SPF, DMARC, DKIM, MX, HTTPS certificate, HTTP→HTTPS redirect, security headers)
- `src/app/api/check/route.ts`: the API the form calls (`POST /api/check` with `{ "domain": "example.com" }`)
- `src/lib/site.ts`: **edit this first.** Email, booking link, prices and package text

All checks are passive: DNS records, the public TLS certificate and response headers. Private and internal addresses are refused, and every redirect is re-checked.

## Run locally

```bash
npm install
npm run dev
```

Open http://localhost:3000.

To preview the production build in Cloudflare's local Workers runtime:

```bash
npm run preview
```

## Deploy (Cloudflare Workers)

The site runs on Cloudflare Workers through the OpenNext adapter (`wrangler.jsonc`, `open-next.config.ts`).

One-time setup in the Cloudflare dashboard: Workers & Pages → Create → Import a repository → pick this repo, then set

- Build command: `npx opennextjs-cloudflare build`
- Deploy command: `npx opennextjs-cloudflare deploy`

After that every push to `main` redeploys. The worker name must stay `exposuremap` (it matches `wrangler.jsonc`).

## Next steps

1. Lead capture: store check results and emails (Supabase)
2. Paid Exposure Snapshot checkout (Stripe)
3. Client portal and monthly monitoring for Monthly Advisor clients
