// Passive, public-information checks for a domain.
// Nothing here scans ports or tests for vulnerabilities: it reads DNS records,
// the public TLS certificate and the website's response headers, the same
// things any browser or mail server sees.

import { promises as dns } from "node:dns";
import net from "node:net";
import tls from "node:tls";
import http from "node:http";
import https from "node:https";

export type Status = "pass" | "warn" | "fail" | "info";

export type CheckResult = {
  id: string;
  group: "email" | "web";
  title: string;
  status: Status;
  summary: string;
  detail?: string;
  fix?: string;
};

export type Report = {
  domain: string;
  checkedAt: string;
  grade: "A" | "B" | "C" | "D" | "F";
  score: number;
  results: CheckResult[];
};

const TIMEOUT_MS = 6000;

// ---------- input ----------

export function normalizeDomain(input: string): string | null {
  let d = (input || "").trim().toLowerCase();
  d = d.replace(/^[a-z]+:\/\//, ""); // strip scheme
  d = d.split(/[/?#]/)[0]; // strip path
  d = d.replace(/:\d+$/, ""); // strip port
  d = d.replace(/^www\./, "");
  d = d.replace(/\.$/, "");
  if (d.length < 4 || d.length > 253) return null;
  if (net.isIP(d)) return null;
  const label = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;
  const parts = d.split(".");
  if (parts.length < 2 || !parts.every((p) => label.test(p))) return null;
  const tld = parts[parts.length - 1];
  if (!/^[a-z]{2,63}$|^xn--[a-z0-9-]+$/.test(tld)) return null;
  const blocked = ["localhost", "local", "internal", "intranet", "lan", "home", "corp", "test", "invalid", "example"];
  if (blocked.includes(tld)) return null;
  return d;
}

// ---------- helpers ----------

function withTimeout<T>(p: Promise<T>, ms = TIMEOUT_MS): Promise<T> {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error("timeout")), ms);
    p.then(
      (v) => {
        clearTimeout(t);
        resolve(v);
      },
      (e) => {
        clearTimeout(t);
        reject(e);
      },
    );
  });
}

async function txt(name: string): Promise<string[]> {
  try {
    const rows = await withTimeout(dns.resolveTxt(name));
    return rows.map((r) => r.join(""));
  } catch {
    return [];
  }
}

export function isPublicIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    if (a === 10 || a === 127 || a === 0) return false;
    if (a === 169 && b === 254) return false;
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && b === 168) return false;
    if (a === 100 && b >= 64 && b <= 127) return false;
    if (a >= 224) return false;
    return true;
  }
  if (net.isIPv6(ip)) {
    const x = ip.toLowerCase();
    if (x === "::1" || x === "::") return false;
    if (x.startsWith("fc") || x.startsWith("fd") || x.startsWith("fe80")) return false;
    if (x.startsWith("::ffff:")) return isPublicIp(x.slice(7));
    return true;
  }
  return false;
}

async function publicAddress(host: string): Promise<string | null> {
  try {
    const v4 = await withTimeout(dns.resolve4(host)).catch(() => [] as string[]);
    const all = v4.length ? v4 : await withTimeout(dns.resolve6(host)).catch(() => [] as string[]);
    if (!all.length) return null;
    // Refuse the whole host if any address is private (protects the server itself).
    if (!all.every(isPublicIp)) return null;
    return all[0];
  } catch {
    return null;
  }
}

type HttpResult = { status: number; headers: http.IncomingHttpHeaders };

// One request, pinned to an address we already verified is public.
function request(url: URL, ip: string): Promise<HttpResult> {
  const lib = url.protocol === "https:" ? https : http;
  return withTimeout(
    new Promise<HttpResult>((resolve, reject) => {
      const req = lib.request(
        url,
        {
          method: "GET",
          headers: { "user-agent": "ExposureMap-Check/1.0 (+passive header check)" },
          lookup: (_h, opts, cb) => {
            const family = net.isIPv6(ip) ? 6 : 4;
            if ((opts as { all?: boolean }).all) {
              (cb as unknown as (e: null, a: { address: string; family: number }[]) => void)(null, [{ address: ip, family }]);
            } else {
              cb(null, ip, family);
            }
          },
        },
        (res) => {
          res.resume();
          resolve({ status: res.statusCode || 0, headers: res.headers });
        },
      );
      req.on("error", reject);
      req.end();
    }),
  );
}

// Follow up to 4 redirects, re-checking every new host.
async function fetchFollow(start: string): Promise<{ final: URL; res: HttpResult; chain: string[] } | null> {
  let url = new URL(start);
  const chain = [url.toString()];
  for (let i = 0; i < 5; i++) {
    const ip = await publicAddress(url.hostname);
    if (!ip) return null;
    const res = await request(url, ip);
    const loc = res.headers.location;
    if (res.status >= 300 && res.status < 400 && loc) {
      url = new URL(loc, url);
      if (!["http:", "https:"].includes(url.protocol)) return null;
      chain.push(url.toString());
      continue;
    }
    return { final: url, res, chain };
  }
  return null;
}

// ---------- email ----------

export function evaluateSpf(records: string[]): CheckResult {
  const spf = records.filter((r) => /^v=spf1(\s|$)/i.test(r));
  const base = { id: "spf", group: "email" as const, title: "SPF record" };
  if (spf.length === 0)
    return {
      ...base,
      status: "fail",
      summary: "No SPF record. Anyone can send email that claims to come from this domain.",
      fix: "Publish a TXT record that lists the services allowed to send your mail, ending in -all or ~all.",
    };
  if (spf.length > 1)
    return {
      ...base,
      status: "fail",
      summary: "More than one SPF record. Mail servers treat this as an error and ignore all of them.",
      detail: spf.join("\n"),
      fix: "Merge them into a single TXT record that starts with v=spf1.",
    };
  const rec = spf[0];
  const lookups = (rec.match(/\b(include:|a(?=[:\s/]|$)|mx(?=[:\s/]|$)|ptr|exists:|redirect=)/gi) || []).length;
  const all = rec.match(/([+?~-]?)all\b/i);
  const q = all ? all[1] || "+" : null;
  if (q === "+")
    return { ...base, status: "fail", summary: "SPF ends in +all, which allows every server on the internet to send as you.", detail: rec, fix: "Change +all to -all or ~all." };
  if (lookups > 10)
    return { ...base, status: "fail", summary: `SPF needs about ${lookups} DNS lookups. The limit is 10, so checks will fail.`, detail: rec, fix: "Remove unused include: entries or flatten the record." };
  if (q === "?" || q === null)
    return { ...base, status: "warn", summary: "SPF exists but does not tell receivers to reject unknown senders.", detail: rec, fix: "End the record with -all (strict) or ~all (soft)." };
  return {
    ...base,
    status: "pass",
    summary: q === "-" ? "SPF is present and strict." : "SPF is present with a soft fail (~all). Fine when DMARC is enforced.",
    detail: rec,
  };
}

export function evaluateDmarc(records: string[]): CheckResult {
  const base = { id: "dmarc", group: "email" as const, title: "DMARC policy" };
  const rec = records.find((r) => /^v=DMARC1/i.test(r));
  if (!rec)
    return {
      ...base,
      status: "fail",
      summary: "No DMARC policy. Receivers have no instruction for mail that fails SPF or DKIM, so spoofed mail gets delivered.",
      fix: "Add a TXT record at _dmarc with v=DMARC1; p=none; rua=mailto:you@yourdomain, then move to quarantine or reject.",
    };
  const tags = Object.fromEntries(
    rec
      .split(";")
      .map((t) => t.trim().split("="))
      .filter((p) => p.length === 2)
      .map(([k, v]) => [k.trim().toLowerCase(), v.trim().toLowerCase()]),
  );
  const p = tags.p;
  const reporting = tags.rua ? "Reports are being collected." : "No reporting address (rua) is set.";
  if (p === "reject" || p === "quarantine") {
    const partial = tags.pct && Number(tags.pct) < 100;
    return {
      ...base,
      status: partial ? "warn" : "pass",
      summary: partial
        ? `DMARC is set to ${p}, but only for ${tags.pct}% of mail.`
        : `DMARC is enforced (p=${p}). Spoofed mail is ${p === "reject" ? "rejected" : "sent to spam"}. ${reporting}`,
      detail: rec,
      fix: partial ? "Raise pct to 100." : undefined,
    };
  }
  return {
    ...base,
    status: "warn",
    summary: `DMARC is in monitor-only mode (p=${p || "missing"}). Spoofed mail still reaches inboxes. ${reporting}`,
    detail: rec,
    fix: "Once reports show your real senders pass, change p=none to p=quarantine, then p=reject.",
  };
}

const DKIM_SELECTORS = ["google", "selector1", "selector2", "default", "k1", "k2", "s1", "s2", "dkim", "mail", "smtp", "mxvault", "zoho", "protonmail"];

async function checkDkim(domain: string): Promise<CheckResult> {
  const base = { id: "dkim", group: "email" as const, title: "DKIM signing" };
  const found: string[] = [];
  await Promise.all(
    DKIM_SELECTORS.map(async (s) => {
      const name = `${s}._domainkey.${domain}`;
      const recs = await txt(name);
      if (recs.some((r) => /v=DKIM1|k=rsa|p=/i.test(r))) {
        found.push(s);
        return;
      }
      try {
        const cn = await withTimeout(dns.resolveCname(name), 3000);
        if (cn.length) found.push(s);
      } catch {
        /* none */
      }
    }),
  );
  if (found.length)
    return { ...base, status: "pass", summary: `DKIM keys found (selector: ${found.sort().join(", ")}).` };
  return {
    ...base,
    status: "warn",
    summary: "No DKIM key at the common selectors. Your provider may use a custom one, or mail is not being signed.",
    fix: "Turn on DKIM signing in your email provider (Microsoft 365, Google Workspace, etc.) and publish the key it gives you.",
  };
}

async function checkMx(domain: string): Promise<CheckResult> {
  const base = { id: "mx", group: "email" as const, title: "Mail servers" };
  try {
    const mx = await withTimeout(dns.resolveMx(domain));
    if (!mx.length) throw new Error("none");
    mx.sort((a, b) => a.priority - b.priority);
    const hosts = mx.map((m) => m.exchange.toLowerCase());
    const provider = hosts.some((h) => h.includes("google") || h.includes("googlemail"))
      ? "Google Workspace"
      : hosts.some((h) => h.includes("outlook.com") || h.includes("protection.outlook"))
        ? "Microsoft 365"
        : null;
    return {
      ...base,
      status: "info",
      summary: provider ? `Mail is handled by ${provider}.` : `Mail is handled by ${hosts[0]}.`,
      detail: hosts.join("\n"),
    };
  } catch {
    return {
      ...base,
      status: "info",
      summary: "This domain does not receive email. If it never sends mail either, SPF -all and DMARC p=reject stop others from faking it.",
    };
  }
}

// ---------- web ----------

async function checkTls(domain: string): Promise<CheckResult> {
  const base = { id: "tls", group: "web" as const, title: "HTTPS certificate" };
  const ip = await publicAddress(domain);
  if (!ip) return { ...base, status: "info", summary: "No public website found at this domain." };
  try {
    const info = await withTimeout(
      new Promise<{ authorized: boolean; error?: string; validTo?: string; issuer?: string; protocol?: string | null }>((resolve, reject) => {
        const sock = tls.connect({ host: ip, port: 443, servername: domain, rejectUnauthorized: false }, () => {
          const cert = sock.getPeerCertificate();
          resolve({
            authorized: sock.authorized,
            error: sock.authorizationError ? String(sock.authorizationError) : undefined,
            validTo: cert?.valid_to,
            issuer: [cert?.issuer?.O || cert?.issuer?.CN].flat()[0],
            protocol: sock.getProtocol(),
          });
          sock.end();
        });
        sock.on("error", reject);
      }),
    );
    const days = info.validTo ? Math.floor((Date.parse(info.validTo) - Date.now()) / 86400000) : NaN;
    const detail = [info.issuer && `Issuer: ${info.issuer}`, info.validTo && `Expires: ${info.validTo}`, info.protocol && `Protocol: ${info.protocol}`]
      .filter(Boolean)
      .join("\n");
    if (!info.authorized)
      return { ...base, status: "fail", summary: `Browsers will show a warning: ${info.error || "certificate is not trusted"}.`, detail, fix: "Install a valid certificate for this exact name (Let's Encrypt is free)." };
    if (days < 14)
      return { ...base, status: "fail", summary: `Certificate expires in ${days} days.`, detail, fix: "Renew now and turn on automatic renewal." };
    if (info.protocol === "TLSv1" || info.protocol === "TLSv1.1")
      return { ...base, status: "warn", summary: `Server negotiated ${info.protocol}, which is outdated.`, detail, fix: "Disable TLS 1.0 and 1.1." };
    if (days < 30)
      return { ...base, status: "warn", summary: `Certificate is valid but expires in ${days} days.`, detail, fix: "Check that automatic renewal is working." };
    return { ...base, status: "pass", summary: `Valid certificate, ${days} days left.`, detail };
  } catch {
    return { ...base, status: "warn", summary: "Could not complete an HTTPS connection on port 443.", fix: "If this domain has a website, make sure it is served over HTTPS." };
  }
}

async function checkRedirect(domain: string): Promise<CheckResult> {
  const base = { id: "redirect", group: "web" as const, title: "HTTP to HTTPS" };
  try {
    const r = await fetchFollow(`http://${domain}/`);
    if (!r) return { ...base, status: "info", summary: "No website answered on plain HTTP." };
    if (r.final.protocol === "https:")
      return { ...base, status: "pass", summary: "Visitors on http:// are sent to the secure version.", detail: r.chain.join("\n→ ") };
    return { ...base, status: "fail", summary: "The site loads over plain HTTP without redirecting to HTTPS.", fix: "Add a permanent (301) redirect from http:// to https://." };
  } catch {
    return { ...base, status: "info", summary: "No website answered on plain HTTP." };
  }
}

export function evaluateHeaders(h: http.IncomingHttpHeaders): CheckResult[] {
  const get = (k: string) => {
    const v = h[k];
    return Array.isArray(v) ? v.join(", ") : v;
  };
  const out: CheckResult[] = [];
  const hsts = get("strict-transport-security");
  const maxAge = hsts ? Number((hsts.match(/max-age=(\d+)/i) || [])[1] || 0) : 0;
  out.push(
    !hsts
      ? { id: "hsts", group: "web", title: "HSTS", status: "warn", summary: "Browsers are not told to always use HTTPS.", fix: "Send Strict-Transport-Security: max-age=31536000; includeSubDomains." }
      : maxAge < 15552000
        ? { id: "hsts", group: "web", title: "HSTS", status: "warn", summary: "HSTS is set but for less than six months.", detail: hsts, fix: "Raise max-age to 31536000 (one year)." }
        : { id: "hsts", group: "web", title: "HSTS", status: "pass", summary: "Browsers are told to always use HTTPS.", detail: hsts },
  );
  const csp = get("content-security-policy");
  const xfo = get("x-frame-options");
  out.push(
    csp
      ? { id: "csp", group: "web", title: "Content Security Policy", status: "pass", summary: "A content security policy limits which scripts can run." }
      : { id: "csp", group: "web", title: "Content Security Policy", status: "warn", summary: "No content security policy, so injected scripts run freely if the site is ever compromised.", fix: "Start with a report-only Content-Security-Policy and tighten it." },
  );
  out.push(
    xfo || (csp && /frame-ancestors/i.test(csp))
      ? { id: "frame", group: "web", title: "Clickjacking protection", status: "pass", summary: "Other sites cannot load this one in a hidden frame." }
      : { id: "frame", group: "web", title: "Clickjacking protection", status: "warn", summary: "Other sites can embed this one in a frame and trick visitors into clicking.", fix: "Send X-Frame-Options: SAMEORIGIN or a CSP frame-ancestors rule." },
  );
  const nosniff = (get("x-content-type-options") || "").toLowerCase() === "nosniff";
  out.push(
    nosniff
      ? { id: "nosniff", group: "web", title: "MIME sniffing", status: "pass", summary: "Browsers are told not to guess file types." }
      : { id: "nosniff", group: "web", title: "MIME sniffing", status: "warn", summary: "Browsers may guess file types, which can turn an upload into a script.", fix: "Send X-Content-Type-Options: nosniff." },
  );
  const server = get("server");
  const powered = get("x-powered-by");
  const leak = [server && /\d/.test(server) ? server : null, powered].filter(Boolean) as string[];
  out.push(
    leak.length
      ? { id: "banner", group: "web", title: "Software versions", status: "warn", summary: "The site announces the software it runs, which helps attackers match known flaws.", detail: leak.join("\n"), fix: "Hide version numbers in Server and remove X-Powered-By." }
      : { id: "banner", group: "web", title: "Software versions", status: "pass", summary: "No software versions are announced in headers." },
  );
  return out;
}

async function checkHeaders(domain: string): Promise<CheckResult[]> {
  try {
    const r = await fetchFollow(`https://${domain}/`);
    if (!r || r.final.protocol !== "https:") return [];
    return evaluateHeaders(r.res.headers);
  } catch {
    return [];
  }
}

// ---------- score ----------

export function grade(results: CheckResult[]): { score: number; grade: Report["grade"] } {
  const weights: Record<string, number> = { spf: 15, dmarc: 20, dkim: 10, tls: 15, redirect: 10, hsts: 8, csp: 7, frame: 5, nosniff: 5, banner: 5 };
  let total = 0;
  let got = 0;
  for (const r of results) {
    const w = weights[r.id];
    if (!w || r.status === "info") continue;
    total += w;
    got += r.status === "pass" ? w : r.status === "warn" ? w * 0.5 : 0;
  }
  const score = total ? Math.round((got / total) * 100) : 0;
  const g = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
  return { score, grade: g };
}

export class CheckError extends Error {
  kind: "not_found" | "lookup_failed";
  constructor(kind: "not_found" | "lookup_failed", message: string) {
    super(message);
    this.kind = kind;
  }
}

// Make sure the domain exists and DNS is reachable before grading anything,
// so a resolver outage never shows up as a failing grade.
async function preflight(domain: string) {
  try {
    await withTimeout(dns.resolveNs(domain));
  } catch (e) {
    const code = (e as { code?: string }).code;
    if (code === "ENOTFOUND") throw new CheckError("not_found", `${domain} does not exist in DNS. Check the spelling.`);
    if (code === "ENODATA") return; // exists, just no NS at this exact name (e.g. a subdomain)
    throw new CheckError("lookup_failed", "DNS lookups are failing right now. Try again in a minute.");
  }
}

export async function runChecks(domain: string): Promise<Report> {
  await preflight(domain);
  const [rootTxt, dmarcTxt, dkim, mx, tlsRes, redirect, headers] = await Promise.all([
    txt(domain),
    txt(`_dmarc.${domain}`),
    checkDkim(domain),
    checkMx(domain),
    checkTls(domain),
    checkRedirect(domain),
    checkHeaders(domain),
  ]);
  const results: CheckResult[] = [mx, evaluateSpf(rootTxt), evaluateDmarc(dmarcTxt), dkim, tlsRes, redirect, ...headers];
  const { score, grade: g } = grade(results);
  return { domain, checkedAt: new Date().toISOString(), score, grade: g, results };
}
