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

## Deploy

Import this repo in Vercel (vercel.com → Add New → Project). There's nothing to configure. Every push to `main` redeploys.

## Next steps

1. Lead capture: store check results and emails (Supabase)
2. Paid Exposure Snapshot checkout (Stripe)
3. Client portal and monthly monitoring for Monthly Advisor clients
