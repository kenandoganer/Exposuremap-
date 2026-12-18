"use client";

import { useState } from "react";
import type { CheckResult, Report, Status } from "@/lib/checks";
import { site } from "@/lib/site";

const STATUS_LABEL: Record<Status, string> = {
  pass: "Good",
  warn: "Needs attention",
  fail: "Problem",
  info: "Note",
};

function Marker({ status }: { status: Status }) {
  // Shape as well as colour, so the result reads without colour vision.
  const common = "shrink-0 mt-1";
  if (status === "pass")
    return (
      <svg className={common} width="16" height="16" viewBox="0 0 16 16" aria-hidden>
        <circle cx="8" cy="8" r="7" fill="var(--pass)" />
      </svg>
    );
  if (status === "warn")
    return (
      <svg className={common} width="16" height="16" viewBox="0 0 16 16" aria-hidden>
        <circle cx="8" cy="8" r="6.25" fill="none" stroke="var(--warn)" strokeWidth="1.5" />
        <path d="M8 1.75a6.25 6.25 0 0 1 0 12.5z" fill="var(--warn)" />
      </svg>
    );
  if (status === "fail")
    return (
      <svg className={common} width="16" height="16" viewBox="0 0 16 16" aria-hidden>
        <circle cx="8" cy="8" r="6.25" fill="none" stroke="var(--fail)" strokeWidth="1.5" />
        <path d="M5.5 5.5l5 5M10.5 5.5l-5 5" stroke="var(--fail)" strokeWidth="1.5" strokeLinecap="round" />
      </svg>
    );
  return (
    <svg className={common} width="16" height="16" viewBox="0 0 16 16" aria-hidden>
      <rect x="4" y="4" width="8" height="8" transform="rotate(45 8 8)" fill="var(--contour)" />
    </svg>
  );
}

function Row({ r }: { r: CheckResult }) {
  const [open, setOpen] = useState(false);
  const more = Boolean(r.detail || r.fix);
  return (
    <li className="border-t border-[var(--rule)] py-4">
      <div className="flex gap-3">
        <Marker status={r.status} />
        <div className="min-w-0 flex-1">
          <p className="flex flex-wrap items-baseline gap-x-3">
            <span className="font-semibold">{r.title}</span>
            <span className="text-sm text-[var(--muted)]">{STATUS_LABEL[r.status]}</span>
          </p>
          <p className="mt-1 max-w-[62ch]">{r.summary}</p>
          {more && (
            <button
              type="button"
              onClick={() => setOpen((o) => !o)}
              aria-expanded={open}
              className="mt-2 text-sm font-semibold text-[var(--teal)] underline underline-offset-4"
            >
              {open ? "Hide details" : r.fix ? "How to fix it" : "Show details"}
            </button>
          )}
          {open && (
            <div className="mt-3 space-y-3 text-sm">
              {r.fix && <p className="max-w-[62ch]">{r.fix}</p>}
              {r.detail && (
                <pre className="overflow-x-auto whitespace-pre-wrap break-all bg-[var(--paper-deep)] p-3 text-[13px] leading-relaxed">
                  {r.detail}
                </pre>
              )}
            </div>
          )}
        </div>
      </div>
    </li>
  );
}

export default function DomainCheck() {
  const [domain, setDomain] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<Report | null>(null);

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError(null);
    setReport(null);
    try {
      const res = await fetch("/api/check", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ domain }),
      });
      const data = await res.json();
      if (!res.ok) setError(data.error || "The check could not finish.");
      else setReport(data as Report);
    } catch {
      setError("Could not reach the checker. Check your connection and try again.");
    } finally {
      setLoading(false);
    }
  }

  const problems = report?.results.filter((r) => r.status === "fail" || r.status === "warn").length ?? 0;
  const mailto = report
    ? `mailto:${site.email}?subject=${encodeURIComponent(`Exposure Snapshot for ${report.domain}`)}&body=${encodeURIComponent(
        `Hi Kenan,\n\nI ran the free check on ${report.domain} (grade ${report.grade}) and would like the full Exposure Snapshot.\n\nName:\nCompany:\nPhone:\n`,
      )}`
    : "";

  return (
    <div>
      <form onSubmit={onSubmit} className="flex max-w-xl flex-col gap-3 sm:flex-row">
        <label htmlFor="domain" className="sr-only">
          Your business domain
        </label>
        <input
          id="domain"
          name="domain"
          inputMode="url"
          autoComplete="url"
          autoCapitalize="none"
          spellCheck={false}
          required
          placeholder="yourcompany.com"
          value={domain}
          onChange={(e) => setDomain(e.target.value)}
          className="min-w-0 flex-1 border-2 border-[var(--ink)] bg-white px-4 py-3 text-lg outline-none focus-visible:ring-4 focus-visible:ring-[var(--teal)]/40"
        />
        <button
          type="submit"
          disabled={loading}
          className="bg-[var(--ink)] px-6 py-3 text-lg font-semibold text-[var(--paper)] hover:bg-[var(--teal)] focus-visible:outline-4 focus-visible:outline-offset-2 focus-visible:outline-[var(--teal)] disabled:opacity-60"
        >
          {loading ? "Checking…" : "Check my domain"}
        </button>
      </form>
      <p className="mt-3 text-sm text-[var(--muted)]">
        Free. Reads only public records: DNS, the HTTPS certificate and website headers. Nothing is scanned or stored.
      </p>

      <div aria-live="polite">
        {error && <p className="mt-6 border-l-4 border-[var(--fail)] pl-4 font-medium">{error}</p>}

        {report && (
          <section className="mt-10" aria-label={`Results for ${report.domain}`}>
            <div className="flex flex-wrap items-end gap-x-8 gap-y-2">
              <p className="display text-[5.5rem] leading-none" aria-label={`Grade ${report.grade}`}>
                {report.grade}
              </p>
              <div className="pb-2">
                <p className="text-xl font-semibold">{report.domain}</p>
                <p className="text-[var(--muted)]">
                  {problems === 0
                    ? "Nothing to fix in these checks."
                    : `${problems} ${problems === 1 ? "item needs" : "items need"} attention. Score ${report.score}/100.`}
                </p>
              </div>
            </div>

            {(["email", "web"] as const).map((g) => {
              const rows = report.results.filter((r) => r.group === g);
              if (!rows.length) return null;
              return (
                <div key={g} className="mt-8">
                  <h3 className="text-lg font-semibold">{g === "email" ? "Email: can someone pretend to be you?" : "Website: is the front door locked?"}</h3>
                  <ul className="mt-2">
                    {rows.map((r) => (
                      <Row key={r.id} r={r} />
                    ))}
                  </ul>
                </div>
              );
            })}

            <div className="mt-10 border-2 border-[var(--ink)] bg-white p-6">
              <p className="text-lg font-semibold">This is the outside of the building.</p>
              <p className="mt-2 max-w-[62ch]">
                The Exposure Snapshot also covers forgotten subdomains, exposed services and leaked employee passwords, and
                comes with a fix list in order of risk.
              </p>
              <div className="mt-4 flex flex-wrap gap-3">
                <a href={mailto} className="bg-[var(--teal)] px-5 py-3 font-semibold text-white hover:bg-[var(--ink)]">
                  Request the Snapshot
                </a>
                {site.bookingUrl && (
                  <a href={site.bookingUrl} className="border-2 border-[var(--ink)] px-5 py-3 font-semibold hover:bg-[var(--paper-deep)]">
                    Book a 20-minute call
                  </a>
                )}
              </div>
            </div>
          </section>
        )}
      </div>
    </div>
  );
}
