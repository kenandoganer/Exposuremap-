@AGENTS.md

# ExposureMap Advisory: project context

Read this first in every session. It replaces the need to re-explain the project.

## What this is

Marketing site and lead-generation platform for **ExposureMap Advisory**, Kenan Doğaner's freelance cybersecurity consulting practice (Frisco, Texas). Kenan has 17+ years in cybersecurity (network security, endpoint, SIEM, EDR, threat intelligence, attack surface management). He is not a full-time developer: explain technical choices in plain language, and he usually writes in Turkish.

Live site: https://exposuremap-lac.vercel.app (Vercel Hobby plan, auto-deploys on every push to `main`).

## Goal

Real side income, not a site for its own sake. The funnel:

**free domain check → trust → paid package → monthly subscription**

- Phase 1 (done, needs real content): landing page + free passive domain check
- Phase 2: lead capture (store emails + results, Supabase) and Stripe checkout for the Exposure Snapshot
- Phase 3: client portal + monthly monitoring for Monthly Advisor clients (recurring revenue)

## Packages (src/lib/site.ts)

Exposure Snapshot, SMB Risk Assessment, Monthly Advisor. Prices in the code ($299 / $1,500 / $750 per month) are **placeholders** until Kenan confirms them.

## Still to fill in

- Real business email (currently hello@exposuremap.example)
- Booking link (Calendly / Cal.com), empty so the button is hidden
- Real prices
- Custom domain (none yet)
- Repo is public; Kenan may switch it to private

## Rules

- **Keep it separate from Kenan's employer.** He works at a threat-intelligence vendor. Never name the employer on the site, never use its data, tools, branding or customer lists. Target small and mid-sized businesses.
- **Checks stay passive.** Only public DNS, the TLS certificate and HTTP response headers. No port scanning or vulnerability probing. Keep the private-IP / SSRF protections in `src/lib/checks.ts`.
- **Vercel Hobby is non-commercial.** Before the site is promoted to real clients, move to Vercel Pro or another host that allows commercial use.
- Copy is in English for US small-business owners: plain language, no jargon in headlines.

## Code map

- `src/lib/site.ts`: contact details, prices, package text
- `src/lib/checks.ts`: SPF, DMARC, DKIM, MX, TLS, HTTP→HTTPS, security headers, grading
- `src/app/api/check/route.ts`: `POST /api/check` with `{ "domain": "..." }`, simple rate limit
- `src/components/DomainCheck.tsx`: form + results UI
- `src/app/page.tsx`, `src/app/layout.tsx`: home page and shell
- Design: Archivo (self-hosted via @fontsource-variable), cool map-paper palette in `globals.css`, contour-line motif. Keep this look.

## Working notes

- Next.js 16 with Cache Components. Read `node_modules/next/dist/docs/` before using unfamiliar APIs.
- Run `npm run lint` and `npm run build` before pushing.
