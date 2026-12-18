// Minimal DNS-over-HTTPS client (Cloudflare's public resolver, JSON API).
// Works the same on Node.js and on Cloudflare Workers, and, unlike the
// Workers build of node:dns, tells "domain does not exist" (NXDOMAIN) apart
// from "domain exists but has no record of this type" (NODATA).

const RESOLVER = "https://cloudflare-dns.com/dns-query";

const TYPES = { A: 1, NS: 2, CNAME: 5, MX: 15, TXT: 16, AAAA: 28 } as const;
export type RecordType = keyof typeof TYPES;
const BY_NUMBER = Object.fromEntries(Object.entries(TYPES).map(([k, v]) => [v, k])) as Record<number, RecordType>;

export class DnsError extends Error {
  code: "ENOTFOUND" | "ENODATA" | "ESERVFAIL";
  constructor(code: DnsError["code"], name: string) {
    super(`${code} ${name}`);
    this.code = code;
  }
}

export type Answer = { type: RecordType; data: string };
type DohResponse = { Status: number; Answer?: { type: number; data: string }[] };

// TXT data comes back quoted and possibly split into several "..." strings.
function parseTxt(data: string): string {
  const parts = data.match(/"((?:[^"\\]|\\.)*)"/g);
  if (!parts) return data;
  return parts.map((p) => p.slice(1, -1).replace(/\\(.)/g, "$1")).join("");
}

const stripDot = (s: string) => s.replace(/\.$/, "");

// Every answer the resolver gives, including the CNAME chain it followed.
// Throws ENOTFOUND when the name does not exist, ESERVFAIL when the lookup itself failed.
export async function answers(name: string, type: RecordType, timeoutMs = 6000): Promise<Answer[]> {
  const url = `${RESOLVER}?name=${encodeURIComponent(name)}&type=${type}`;
  let json: DohResponse;
  try {
    const res = await fetch(url, { headers: { accept: "application/dns-json" }, signal: AbortSignal.timeout(timeoutMs) });
    if (!res.ok) throw new Error(`resolver HTTP ${res.status}`);
    json = (await res.json()) as DohResponse;
  } catch {
    throw new DnsError("ESERVFAIL", name);
  }
  if (json.Status === 3) throw new DnsError("ENOTFOUND", name);
  if (json.Status !== 0) throw new DnsError("ESERVFAIL", name);
  return (json.Answer || [])
    .filter((a) => BY_NUMBER[a.type])
    .map((a) => ({ type: BY_NUMBER[a.type], data: a.type === TYPES.TXT ? parseTxt(a.data) : stripDot(a.data) }));
}

// Only records of the type asked for; throws ENODATA when there are none.
export async function query(name: string, type: RecordType, timeoutMs?: number): Promise<string[]> {
  const data = (await answers(name, type, timeoutMs)).filter((a) => a.type === type).map((a) => a.data);
  if (!data.length) throw new DnsError("ENODATA", name);
  return data;
}

export const resolveTxt = (name: string) => query(name, "TXT");
export const resolve4 = (name: string) => query(name, "A");
export const resolve6 = (name: string) => query(name, "AAAA");
export const resolveNs = (name: string) => query(name, "NS");
export async function resolveMx(name: string): Promise<{ priority: number; exchange: string }[]> {
  return (await query(name, "MX")).map((d) => {
    const [p, ex] = d.split(/\s+/);
    return { priority: Number(p), exchange: stripDot(ex || "") };
  });
}
