import { CheckError, normalizeDomain, runChecks } from "@/lib/checks";

export const maxDuration = 25;

// Simple per-instance rate limit. Good enough to stop casual abuse;
// move to a shared store (e.g. Upstash) once traffic grows.
const hits = new Map<string, number[]>();
const WINDOW_MS = 10 * 60 * 1000;
const LIMIT = 8;

function limited(ip: string): boolean {
  const now = Date.now();
  const recent = (hits.get(ip) || []).filter((t) => now - t < WINDOW_MS);
  recent.push(now);
  hits.set(ip, recent);
  if (hits.size > 5000) hits.clear();
  return recent.length > LIMIT;
}

export async function POST(request: Request) {
  const ip = request.headers.get("cf-connecting-ip") || (request.headers.get("x-forwarded-for") || "unknown").split(",")[0].trim();
  if (limited(ip)) {
    return Response.json({ error: "Too many checks from your network. Try again in 10 minutes." }, { status: 429 });
  }

  let body: { domain?: unknown };
  try {
    body = await request.json();
  } catch {
    return Response.json({ error: "Send a JSON body with a domain field." }, { status: 400 });
  }

  const domain = normalizeDomain(typeof body.domain === "string" ? body.domain : "");
  if (!domain) {
    return Response.json({ error: "Enter a domain name, like yourcompany.com." }, { status: 400 });
  }

  try {
    const report = await runChecks(domain);
    return Response.json(report, { headers: { "cache-control": "no-store" } });
  } catch (e) {
    if (e instanceof CheckError) {
      return Response.json({ error: e.message }, { status: e.kind === "not_found" ? 404 : 503 });
    }
    return Response.json({ error: "The check could not finish. Try again in a minute." }, { status: 502 });
  }
}
