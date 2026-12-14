const siteUrl = (
  process.env.NEXT_PUBLIC_SITE_URL ||
  process.env.RENDER_EXTERNAL_URL ||
  "https://traceward.onrender.com"
).replace(/\/+$/, "");

const LLMS_TXT = `# TraceWard — Security Posture & Live Threat Console

> TraceWard is a self-hostable, zero-external-API security posture scanner and live runtime threat detection console for websites and backend APIs.

## Canonical URL
- Web App & Free Quick Scanner: ${siteUrl}
- Security Headers & CSP Builder Tool: ${siteUrl}/tools/headers
- Source Repository: https://github.com/singhaman22435-hue/TraceWard

## What TraceWard Solves
TraceWard helps web developers, indie founders, and small security teams verify external website posture and detect runtime application attacks in one lightweight console without relying on third-party commercial security APIs.

## Core Capabilities
1. **External Security Posture Audit (SSRF-Guarded)**
   - Inspects TLS certificate validity, expiration countdown, and protocol version.
   - Audits security headers: HSTS, Content-Security-Policy (CSP), X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, and COOP.
   - Checks Set-Cookie security flags (HttpOnly, Secure, SameSite), HTML leaked secrets, mixed content, external script SRI, permissive CORS, security.txt, and DNS records (SPF, DMARC, CAA).
   - Runs verified exposure probes (.env, .git, backup.sql, actuator, swagger.json) after domain verification.
   - Free no-login Quick Scanner on ${siteUrl} (3 scans/hour) + Free Security Headers & CSP Builder at ${siteUrl}/tools/headers.

2. **Live Runtime Threat Detection (\`/api/v1/ingest\`)**
   - Fail-open API key ingestion (\`x-api-key: sg_live_...\`) designed to never block application traffic.
   - Detects sliding-window brute-force login bursts, SQL injection probes, XSS payloads, path traversal attempts, HTTP 5xx/scanner spikes, and privileged admin escalations.
   - Streams alerts in real time over Server-Sent Events (SSE).
   - Dispatches \`X-TraceWard-Signature\` (HMAC-SHA256) signed outbound webhooks with Alert Outbox retry support.

3. **Stack-Aware Remediation Guides**
   - Provides copy-paste remediation patches for Next.js, Express, Nginx, WordPress, Cloudflare, and Generic apps.

4. **Security & Self-Hosting Architecture**
   - Authentication: \`scrypt\` password hashing with constant-time verification, HMAC-SHA256 signed HttpOnly session cookies, 8-attempt login lockout, CSRF origin validation, IP blocklists, audit logs, and \`owner\` / \`admin\` / \`viewer\` workspace RBAC.
   - Storage: PostgreSQL (Neon / Docker) or zero-config local SQLite (WAL) with automatic 30-day event retention.

## Availability
- Open Developer Beta is live and free to test at ${siteUrl}.
- Self-hostable via Docker Compose (\`postgres:17-alpine\` + Next.js) with zero paid dependencies.
`;

export function GET() {
  return new Response(LLMS_TXT, {
    headers: {
      "Content-Type": "text/plain; charset=utf-8",
      "Cache-Control": "public, max-age=3600",
    },
  });
}
