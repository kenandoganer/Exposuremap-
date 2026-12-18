import DomainCheck from "@/components/DomainCheck";
import { packages, site } from "@/lib/site";

function Contours() {
  // Topographic lines: the "map" in ExposureMap.
  const rings = Array.from({ length: 9 }, (_, i) => i);
  return (
    <svg
      aria-hidden
      viewBox="0 0 600 600"
      className="pointer-events-none absolute -right-40 -top-24 hidden h-[720px] w-[720px] text-[var(--contour)] opacity-50 lg:block"
    >
      {rings.map((i) => {
        const s = 1 + i * 0.32;
        return (
          <path
            key={i}
            d="M300 120c70-6 150 30 170 100s-20 120-60 170-110 80-170 60-120-70-130-140 20-110 70-150 50-36 120-40z"
            fill="none"
            stroke="currentColor"
            strokeWidth={i % 4 === 0 ? 1.6 : 0.8}
            transform={`translate(${300 - 300 * s} ${290 - 290 * s}) scale(${s}) rotate(${i * 4} 300 290)`}
            vectorEffect="non-scaling-stroke"
          />
        );
      })}
    </svg>
  );
}

const steps = [
  { title: "Run the free check", text: "Two minutes. See how your email and website look from the outside." },
  { title: "Get the Snapshot", text: "I map everything tied to your business online and rank what matters." },
  { title: "Fix it together", text: "Plain-language steps for you or your IT provider, with help when you get stuck." },
  { title: "Keep watching", text: "New risks appear every month. The Monthly Advisor catches them early." },
];

const risks = [
  {
    title: "Fake invoices from your own domain",
    text: "Without SPF and DMARC, a criminal can send email as you@yourcompany.com to your clients and your bank.",
  },
  {
    title: "Passwords already on the market",
    text: "Staff reuse work passwords on other sites. When those sites leak, the passwords are sold.",
  },
  {
    title: "Systems you forgot you had",
    text: "Old test sites, remote-access portals and cloud storage left open are how most small-business breaches start.",
  },
];

export default function Home() {
  return (
    <>

      <main className="flex-1">
        <section className="relative overflow-hidden">
          <Contours />
          <div className="relative mx-auto max-w-6xl px-6 pb-20 pt-10 sm:pt-16">
            <h1 className="display max-w-[16ch] text-[2.6rem] leading-[1.02] sm:text-[4.25rem]">
              What can strangers see about your business?
            </h1>
            <p className="mt-6 max-w-[52ch] text-xl text-[var(--muted)]">
              Attackers start with what is public. Enter your domain and get a plain-English report in under a minute.
            </p>
            <div className="mt-10">
              <DomainCheck />
            </div>
          </div>
        </section>

        <section className="border-t-2 border-[var(--ink)] bg-white">
          <div className="mx-auto grid max-w-6xl gap-10 px-6 py-16 md:grid-cols-[1fr_2fr]">
            <h2 className="display text-3xl leading-tight">How small businesses get hit</h2>
            <dl className="grid gap-8">
              {risks.map((r) => (
                <div key={r.title} className="border-l-4 border-[var(--teal)] pl-5">
                  <dt className="text-lg font-semibold">{r.title}</dt>
                  <dd className="mt-1 max-w-[60ch] text-[var(--muted)]">{r.text}</dd>
                </div>
              ))}
            </dl>
          </div>
        </section>

        <section id="how" className="mx-auto max-w-6xl px-6 py-20">
          <h2 className="display text-3xl">How it works</h2>
          <ol className="mt-10 grid gap-10 sm:grid-cols-2 lg:grid-cols-4">
            {steps.map((s, i) => (
              <li key={s.title}>
                <span className="display block text-5xl text-[var(--teal)]">{i + 1}</span>
                <p className="mt-3 text-lg font-semibold">{s.title}</p>
                <p className="mt-1 text-[var(--muted)]">{s.text}</p>
              </li>
            ))}
          </ol>
        </section>

        <section id="packages" className="border-y-2 border-[var(--ink)]">
          <div className="mx-auto max-w-6xl px-6 py-20">
            <h2 className="display text-3xl">Packages</h2>
            <p className="mt-3 max-w-[60ch] text-[var(--muted)]">Fixed prices, written reports, no long contracts.</p>
            <div className="mt-10 grid border-2 border-[var(--ink)] lg:grid-cols-3">
              {packages.map((p, i) => (
                <article
                  key={p.id}
                  className={[
                    "flex flex-col p-7",
                    i > 0 ? "border-t-2 border-[var(--ink)] lg:border-l-2 lg:border-t-0" : "",
                    p.featured ? "bg-[var(--ink)] text-[var(--paper)]" : "bg-white",
                  ].join(" ")}
                >
                  <h3 className="text-xl font-semibold">{p.name}</h3>
                  <p className="mt-4">
                    <span className="display text-4xl">{p.price}</span>{" "}
                    <span className={p.featured ? "text-[var(--rule)]" : "text-[var(--muted)]"}>{p.cadence}</span>
                  </p>
                  <p className="mt-4">{p.summary}</p>
                  <ul className="mt-5 space-y-2">
                    {p.includes.map((x) => (
                      <li key={x} className="flex gap-3">
                        <svg width="12" height="12" viewBox="0 0 12 12" className="mt-[7px] shrink-0" aria-hidden>
                          <rect x="2" y="2" width="8" height="8" transform="rotate(45 6 6)" fill="currentColor" />
                        </svg>
                        <span>{x}</span>
                      </li>
                    ))}
                  </ul>
                  <p className={["mt-6 text-sm", p.featured ? "text-[var(--rule)]" : "text-[var(--muted)]"].join(" ")}>
                    Right for you if: {p.bestFor}
                  </p>
                  <div className="mt-auto pt-8">
                    <a
                      href={`mailto:${site.email}?subject=${encodeURIComponent(p.name)}`}
                      className={[
                        "inline-block px-5 py-3 font-semibold",
                        p.featured ? "bg-[var(--paper)] text-[var(--ink)] hover:bg-white" : "bg-[var(--ink)] text-[var(--paper)] hover:bg-[var(--teal)]",
                      ].join(" ")}
                    >
                      Ask about {p.name}
                    </a>
                  </div>
                </article>
              ))}
            </div>
          </div>
        </section>

        <section id="about" className="mx-auto grid max-w-6xl gap-10 px-6 py-20 md:grid-cols-[1fr_2fr]">
          <h2 className="display text-3xl leading-tight">Who does the work</h2>
          <div className="max-w-[62ch] space-y-4 text-lg">
            <p>
              I&apos;m {site.owner}. I have spent 17 years in cybersecurity: network security, endpoint protection, SIEM and EDR,
              threat intelligence and attack surface management, working with companies from small offices to global enterprises.
            </p>
            <p>
              Large companies pay for teams that watch their exposure every day. ExposureMap brings the same view to small and
              mid-sized businesses, in plain language and at a fixed price. Every finding comes with the action to take.
            </p>
            <p className="text-[var(--muted)]">Based in {site.location}. Working with clients across the US.</p>
          </div>
        </section>

        <section id="contact" className="bg-[var(--ink)] text-[var(--paper)]">
          <div className="mx-auto max-w-6xl px-6 py-20">
            <h2 className="display max-w-[20ch] text-3xl sm:text-4xl">Not sure where to start? Ask.</h2>
            <p className="mt-4 max-w-[56ch] text-lg text-[var(--rule)]">
              Tell me what your business does and what worries you. I&apos;ll reply within one business day with what I&apos;d
              check first.
            </p>
            <div className="mt-8 flex flex-wrap gap-3">
              <a href={`mailto:${site.email}`} className="bg-[var(--paper)] px-6 py-3 font-semibold text-[var(--ink)] hover:bg-white">
                Email {site.email}
              </a>
              {site.bookingUrl && (
                <a href={site.bookingUrl} className="border-2 border-[var(--paper)] px-6 py-3 font-semibold hover:bg-[var(--teal)]">
                  Book a 20-minute call
                </a>
              )}
            </div>
          </div>
        </section>
      </main>

      <footer className="mx-auto w-full max-w-6xl px-6 py-8 text-sm text-[var(--muted)]">
        <p>
          © {2026} {site.name}. The free check reads public DNS, certificate and header information only. It is not a
          penetration test.
        </p>
      </footer>
    </>
  );
}
