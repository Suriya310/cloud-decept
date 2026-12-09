/** @type {import('next').NextConfig} */
// G9a: the open rewrites to internal services were removed. All service calls
// now go through the authenticated, allow-listed route handler at
// src/app/api/[service]/[...path]/route.ts (which also carries the long
// ai-analysis timeout that `experimental.proxyTimeout` used to provide).
const securityHeaders = [
  { key: 'X-Frame-Options', value: 'DENY' },
  { key: 'Content-Security-Policy', value: "frame-ancestors 'none'" },
  { key: 'X-Content-Type-Options', value: 'nosniff' },
  { key: 'Referrer-Policy', value: 'no-referrer' },
  { key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' },
];

const nextConfig = {
  reactStrictMode: true,
  output: 'standalone',
  poweredByHeader: false,
  async headers() {
    return [{ source: '/:path*', headers: securityHeaders }];
  },
};

module.exports = nextConfig;
