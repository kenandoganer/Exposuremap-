import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  // cacheComponents / partialPrefetching are off: the Cloudflare adapter
  // (OpenNext) does not support them yet and pages hang on Workers.
  // The site uses no Cache Components APIs, so nothing else changes.
  turbopack: {
    rules: {
      "*.css": {
        loaders: ["@tailwindcss/turbopack"],
        as: "*.css",
      },
    },
  },
};

export default nextConfig;
