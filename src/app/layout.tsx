import type { Metadata } from "next";
import Link from "next/link";
// Self-hosted Archivo (width + weight axes), served from this site rather than Google.
import "@fontsource-variable/archivo/wdth.css";
import "./globals.css";

export const metadata: Metadata = {
  title: "ExposureMap Advisory | Cyber exposure checks for small businesses",
  description:
    "Find out what attackers can see about your business. Free domain check, plus exposure snapshots, risk assessments and a monthly security advisor for small businesses.",
};

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en" className="h-full antialiased">
      <body className="min-h-full flex flex-col">
        <header className="mx-auto flex w-full max-w-6xl items-center justify-between px-6 py-6">
          <Link href="/" className="display text-xl">
            ExposureMap
          </Link>
          <nav aria-label="Main" className="hidden gap-8 text-[15px] font-medium sm:flex">
            <Link href="/#packages" className="underline-offset-4 hover:underline">Packages</Link>
            <Link href="/#how" className="underline-offset-4 hover:underline">How it works</Link>
            <Link href="/#about" className="underline-offset-4 hover:underline">About</Link>
            <Link href="/#contact" className="underline-offset-4 hover:underline">Contact</Link>
          </nav>
        </header>
        {children}
      </body>
    </html>
  );
}
