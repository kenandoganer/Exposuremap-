// Site-wide settings. Edit this file to change contact details, prices and package text.

export const site = {
  name: "ExposureMap Advisory",
  tagline: "See your business the way an attacker does.",
  owner: "Kenan Doğaner",
  // TODO: replace with your business email.
  email: "hello@exposuremap.example",
  // TODO: replace with your Calendly / Cal.com link. Leave empty to hide the button.
  bookingUrl: "",
  location: "Frisco, Texas",
};

export type Package = {
  id: string;
  name: string;
  // TODO: set your real prices.
  price: string;
  cadence: string;
  summary: string;
  includes: string[];
  bestFor: string;
  featured?: boolean;
};

export const packages: Package[] = [
  {
    id: "snapshot",
    name: "Exposure Snapshot",
    price: "$299",
    cadence: "one time",
    summary:
      "A written review of everything about your business that can be seen from the internet.",
    includes: [
      "Domains, subdomains and public services",
      "Email spoofing and phishing risk",
      "Leaked employee credentials",
      "A short, prioritized fix list",
    ],
    bestFor: "You want to know where you stand before spending more.",
  },
  {
    id: "assessment",
    name: "SMB Risk Assessment",
    price: "$1,500",
    cadence: "one time",
    summary:
      "The Snapshot plus a look inside: accounts, backups, devices and the vendors you rely on.",
    includes: [
      "Everything in the Snapshot",
      "Microsoft 365 or Google Workspace review",
      "Backup and recovery check",
      "A 60-minute walkthrough with your team",
    ],
    bestFor: "You need answers for an insurer, a client or an audit.",
    featured: true,
  },
  {
    id: "advisor",
    name: "Monthly Advisor",
    price: "$750",
    cadence: "per month",
    summary:
      "A security lead on call, without hiring one. Your exposure is watched and you hear about changes first.",
    includes: [
      "Monthly exposure monitoring and report",
      "Alerts when something new appears",
      "Email and call support for security questions",
      "Quarterly review of your fix list",
    ],
    bestFor: "You want someone to keep watching after the first fix.",
  },
];
