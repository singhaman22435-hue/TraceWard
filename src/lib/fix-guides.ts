export interface FixGuide {
  slug: string;
  title: string;
  summary: string;
  whyItMatters: string;
  verifySteps: string[];
  snippets: Record<string, { label: string; code: string }>;
}

const GUIDES: Record<string, FixGuide> = {
  "enable-https-hsts": {
    slug: "enable-https-hsts",
    title: "Enforce HTTPS & Enable Strict-Transport-Security (HSTS)",
    summary: "Redirect all HTTP traffic to HTTPS and instruct browsers to only connect over encrypted TLS.",
    whyItMatters: "Without HTTPS + HSTS, attackers on public Wi-Fi or local networks can intercept or downgrade user sessions.",
    verifySteps: [
      "Visit http://yourdomain.com and confirm it returns a 301/308 redirect to https://yourdomain.com.",
      "Inspect response headers and confirm Strict-Transport-Security has max-age >= 31536000.",
      "Run a new TraceWard scan to mark this finding resolved.",
    ],
    snippets: {
      "Next.js": {
        label: "next.config.ts",
        code: `async headers() {
  return [{
    source: "/(.*)",
    headers: [
      { key: "Strict-Transport-Security", value: "max-age=31536000; includeSubDomains; preload" }
    ]
  }];
}`,
      },
      Express: {
        label: "Express + Helmet",
        code: `import helmet from "helmet";
app.use(helmet.hsts({ maxAge: 31536000, includeSubDomains: true, preload: true }));`,
      },
      Nginx: {
        label: "nginx.conf",
        code: `server {
  listen 80;
  return 301 https://$host$request_uri;
}
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;`,
      },
      Cloudflare: {
        label: "Cloudflare Dashboard",
        code: `SSL/TLS -> Edge Certificates -> Enable "Always Use HTTPS"
SSL/TLS -> Edge Certificates -> Enable "HTTP Strict Transport Security (HSTS)" (12 months)`,
      },
      WordPress: {
        label: ".htaccess",
        code: `Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains" env=HTTPS`,
      },
      Generic: {
        label: "HTTP Response Header",
        code: `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`,
      },
    },
  },

  "tls-certificate": {
    slug: "tls-certificate",
    title: "Renew or Fix TLS/SSL Certificate",
    summary: "Ensure your TLS certificate is valid, issued by a trusted CA, and has at least 30 days remaining.",
    whyItMatters: "Expired or untrusted certificates trigger browser security warnings and break API integrations.",
    verifySteps: [
      "Check certificate expiry and intermediate chain.",
      "Enable automated renewal (e.g. Certbot / ACME / Cloudflare).",
      "Re-run TraceWard scan to verify valid TLS.",
    ],
    snippets: {
      Nginx: {
        label: "Certbot Auto-Renew",
        code: `sudo certbot --nginx -d yourdomain.com -d www.yourdomain.com
sudo certbot renew --dry-run`,
      },
      Cloudflare: {
        label: "Cloudflare SSL/TLS",
        code: `Set SSL/TLS encryption mode to "Full (strict)" and verify Origin Certificate is installed on your host.`,
      },
      Generic: {
        label: "Check Certificate via OpenSSL",
        code: `openssl s_client -connect yourdomain.com:443 -servername yourdomain.com | openssl x509 -noout -dates -issuer`,
      },
    },
  },

  "add-csp": {
    slug: "add-csp",
    title: "Configure Content-Security-Policy (CSP)",
    summary: "Restrict where scripts, styles, and frames can load from to neutralize XSS and script injection.",
    whyItMatters: "A strong CSP blocks unauthorized inline scripts and malicious third-party domains even if an injection bug exists.",
    verifySteps: [
      "Start with Content-Security-Policy-Report-Only if unsure, then enforce Content-Security-Policy.",
      "Ensure frame-ancestors 'none' (or 'self') and object-src 'none' are present.",
    ],
    snippets: {
      "Next.js": {
        label: "next.config.ts",
        code: `{
  key: "Content-Security-Policy",
  value: "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none';"
}`,
      },
      Express: {
        label: "Express + Helmet",
        code: `app.use(helmet.contentSecurityPolicy({
  directives: {
    defaultSrc: ["'self'"],
    scriptSrc: ["'self'"],
    objectSrc: ["'none'"],
    frameAncestors: ["'none'"],
  },
}));`,
      },
      Nginx: {
        label: "nginx.conf",
        code: `add_header Content-Security-Policy "default-src 'self'; object-src 'none'; frame-ancestors 'none';" always;`,
      },
      Generic: {
        label: "HTTP Response Header",
        code: `Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self';`,
      },
    },
  },

  "harden-browser-headers": {
    slug: "harden-browser-headers",
    title: "Add Missing Browser Security Headers",
    summary: "Set X-Content-Type-Options, X-Frame-Options, Referrer-Policy, and Permissions-Policy.",
    whyItMatters: "These headers stop MIME-sniffing attacks, clickjacking in hidden iframes, and accidental URL/token leakage.",
    verifySteps: [
      "Confirm X-Content-Type-Options: nosniff and X-Frame-Options: DENY (or SAMEORIGIN) are returned.",
      "Confirm Referrer-Policy and Permissions-Policy are set.",
    ],
    snippets: {
      "Next.js": {
        label: "next.config.ts",
        code: `headers: [
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
]`,
      },
      Express: {
        label: "Express + Helmet",
        code: `import helmet from "helmet";
app.use(helmet()); // Enables X-Content-Type-Options, X-Frame-Options, Referrer-Policy`,
      },
      Nginx: {
        label: "nginx.conf",
        code: `add_header X-Content-Type-Options "nosniff" always;
add_header X-Frame-Options "DENY" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;`,
      },
      WordPress: {
        label: ".htaccess",
        code: `<IfModule mod_headers.c>
  Header always set X-Content-Type-Options "nosniff"
  Header always set X-Frame-Options "SAMEORIGIN"
  Header always set Referrer-Policy "strict-origin-when-cross-origin"
</IfModule>`,
      },
      Generic: {
        label: "HTTP Response Headers",
        code: `X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: camera=(), microphone=(), geolocation=()`,
      },
    },
  },

  "hide-server-banner": {
    slug: "hide-server-banner",
    title: "Remove Server Version & Framework Banners",
    summary: "Suppress X-Powered-By and detailed Server version headers to reduce automated fingerprinting.",
    whyItMatters: "Attackers scan for exact framework/server versions (e.g., PHP/7.x, Express) to match known exploits.",
    verifySteps: [
      "Verify X-Powered-By is absent and Server does not reveal minor version numbers.",
    ],
    snippets: {
      "Next.js": {
        label: "next.config.ts",
        code: `const nextConfig = { poweredByHeader: false };`,
      },
      Express: {
        label: "app.ts",
        code: `app.disable("x-powered-by");`,
      },
      Nginx: {
        label: "nginx.conf",
        code: `server_tokens off;`,
      },
      Generic: {
        label: "Header Removal",
        code: `Disable X-Powered-By in your web framework and set server_tokens off in your reverse proxy.`,
      },
    },
  },

  "fix-cors": {
    slug: "fix-cors",
    title: "Restrict Permissive CORS Configuration",
    summary: "Never reflect arbitrary Origin headers alongside Access-Control-Allow-Credentials: true.",
    whyItMatters: "Reflected CORS with credentials allows any malicious website to read authenticated API responses from your users' browsers.",
    verifySteps: [
      "Replace wildcard/dynamic origin reflection with an explicit allowlist of trusted origins.",
    ],
    snippets: {
      Express: {
        label: "CORS Allowlist",
        code: `import cors from "cors";
const ALLOWLIST = new Set(["https://app.yourdomain.com"]);
app.use(cors({
  origin: (origin, cb) => cb(null, !origin || ALLOWLIST.has(origin)),
  credentials: true,
}));`,
      },
      "Next.js": {
        label: "Route Handler Allowlist",
        code: `const origin = req.headers.get("origin");
if (origin && ALLOWED_ORIGINS.has(origin)) {
  res.headers.set("Access-Control-Allow-Origin", origin);
  res.headers.set("Vary", "Origin");
}`,
      },
      Generic: {
        label: "Strict Origin Check",
        code: `Validate req.headers.origin against a static Set of exact HTTPS origins before setting Access-Control-Allow-Origin.`,
      },
    },
  },

  "dns-email-security": {
    slug: "dns-email-security",
    title: "Configure SPF, DMARC & CAA DNS Records",
    summary: "Protect your domain against phishing spoofing (SPF + DMARC) and unauthorized SSL certs (CAA).",
    whyItMatters: "Missing SPF/DMARC lets scammers send forged emails from your domain; missing CAA lets any CA issue certs for it.",
    verifySteps: [
      "Publish a TXT SPF record on your root domain (e.g., v=spf1 include:_spf.yourmail.com -all).",
      "Publish a TXT record at _dmarc.yourdomain.com.",
      "Publish a CAA record restricting issuance to your chosen CA (e.g., letsencrypt.org).",
    ],
    snippets: {
      Cloudflare: {
        label: "Cloudflare DNS Records",
        code: `TXT  @       "v=spf1 -all" (or include your mail sender, e.g. include:_spf.google.com ~all)
TXT  _dmarc  "v=DMARC1; p=quarantine; rua=mailto:security@yourdomain.com"
CAA  @       0 issue "letsencrypt.org"`,
      },
      Generic: {
        label: "Standard DNS Zone Records",
        code: `@       IN TXT "v=spf1 -all"
_dmarc  IN TXT "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s;"
@       IN CAA 0 issue "letsencrypt.org"`,
      },
    },
  },

  "remove-exposed-files": {
    slug: "remove-exposed-files",
    title: "Block Public Access to Exposed Sensitive Files",
    summary: "Immediately remove or deny access to .env, .git, and debug scripts, and rotate any exposed secrets.",
    whyItMatters: "Public .env or .git folders leak database passwords, API keys, and full source code to automated bots in minutes.",
    verifySteps: [
      "Block dotfiles (/.env, /.git) at the web server / CDN layer.",
      "Rotate every secret/API key that may have been exposed.",
      "Re-run TraceWard scan to confirm 403/404 response.",
    ],
    snippets: {
      Nginx: {
        label: "nginx.conf",
        code: `location ~ /\\.(?!well-known).* {
  deny all;
  return 404;
}`,
      },
      WordPress: {
        label: ".htaccess",
        code: `<FilesMatch "^\\.(env|git|htaccess)">
  Require all denied
</FilesMatch>`,
      },
      Generic: {
        label: "Immediate Incident Checklist",
        code: `1. Block /.env and /.git/* at reverse proxy/CDN.
2. Delete phpinfo.php or debug files from webroot.
3. Rotate all DB credentials, JWT secrets, and third-party API keys.`,
      },
    },
  },

  "mitigate-brute-force": {
    slug: "mitigate-brute-force",
    title: "Mitigate Brute-Force & Credential Stuffing",
    summary: "Add per-IP and per-account rate limiting, progressive delays, and MFA on login endpoints.",
    whyItMatters: "Repeated failed logins indicate automated password-guessing or leaked credential-stuffing attacks.",
    verifySteps: [
      "Confirm offending IP or targeted accounts in the Incident timeline.",
      "Apply login rate limiting (e.g., max 5 attempts / minute) and enable MFA.",
    ],
    snippets: {
      "Next.js": {
        label: "Login Rate Limit Pattern",
        code: `const result = checkSlidingWindow(\`login:\${ip}:\${email}\`, 5, 60_000);
if (!result.allowed) {
  return NextResponse.json({ error: "Too many login attempts" }, { status: 429 });
}`,
      },
      Express: {
        label: "express-rate-limit",
        code: `import rateLimit from "express-rate-limit";
app.post("/login", rateLimit({ windowMs: 15 * 60 * 1000, max: 10 }), loginHandler);`,
      },
      Nginx: {
        label: "nginx.conf",
        code: `limit_req_zone $binary_remote_addr zone=login_limit:10m rate=5r/m;
location /login { limit_req zone=login_limit burst=3 nodelay; }`,
      },
      Generic: {
        label: "Defense Checklist",
        code: `1. Enforce sliding-window rate limits per IP + username.
2. Require MFA/passkeys for admin accounts.
3. Force password reset if a targeted account had a suspicious login.`,
      },
    },
  },

  "mitigate-injection": {
    slug: "mitigate-injection",
    title: "Block SQLi, XSS & Path Traversal Probes",
    summary: "Ensure all database queries are parameterized, outputs are escaped, and file paths are canonicalized.",
    whyItMatters: "Attackers continuously probe query parameters and bodies for SQL injection, XSS payloads, and ../ directory traversal.",
    verifySteps: [
      "Inspect the flagged route and payload in the Security Events log.",
      "Verify parameterized queries (never string concatenation) and strict schema validation (Zod).",
    ],
    snippets: {
      "Next.js": {
        label: "Zod + Parameterized Query",
        code: `const input = z.object({ id: z.string().uuid() }).parse(body);
const row = db.prepare("SELECT id, name FROM items WHERE id = ?").get(input.id);`,
      },
      Express: {
        label: "Safe Path Resolution",
        code: `const resolved = path.resolve(BASE_DIR, userFile);
if (!resolved.startsWith(BASE_DIR + path.sep)) {
  return res.status(403).json({ error: "Invalid path" });
}`,
      },
      Generic: {
        label: "Hardening Checklist",
        code: `1. Use prepared statements / ORM parameterized queries everywhere.
2. Validate all request payloads with strict schemas (allowlist types & lengths).
3. Canonicalize file paths and verify base-directory containment.`,
      },
    },
  },

  "mitigate-error-spike": {
    slug: "mitigate-error-spike",
    title: "Investigate 4xx/5xx Spike or Scraper Activity",
    summary: "Audit routes generating bursts of 401/403/404/500 responses for scanners, misconfigured clients, or DoS.",
    whyItMatters: "Sudden error spikes often indicate directory brute-forcing, broken deployments, or resource exhaustion attempts.",
    verifySteps: [
      "Check which routes and IPs generated the burst in Recent Events.",
      "Add request validation, caching, or rate limiting on noisy endpoints.",
    ],
    snippets: {
      Nginx: {
        label: "Rate Limit API Burst",
        code: `limit_req_zone $binary_remote_addr zone=api_limit:10m rate=30r/s;
location /api/ { limit_req zone=api_limit burst=20 nodelay; }`,
      },
      Generic: {
        label: "Triage Checklist",
        code: `1. Distinguish 404 scanner noise vs 500 server crashes.
2. Ensure unhandled exceptions return safe 500s without crashing the process.
3. Add rate limits to unauthenticated endpoints.`,
      },
    },
  },

  "review-admin-action": {
    slug: "review-admin-action",
    title: "Audit Sensitive Admin / Privilege Action",
    summary: "Verify that privileged changes (role promotion, key creation, data export) were authorized.",
    whyItMatters: "Monitoring sensitive admin actions catches compromised admin sessions or insider misuse immediately.",
    verifySteps: [
      "Confirm the actor email/ID and source IP match an authorized team member.",
      "If unauthorized, revoke active sessions, rotate API keys, and reset credentials.",
    ],
    snippets: {
      Generic: {
        label: "Incident Response Checklist",
        code: `1. Confirm change with the named actor out-of-band.
2. If unexpected: revoke sessions, rotate API keys, and review recent audit logs.`,
      },
    },
  },

  "harden-cookies": {
    slug: "harden-cookies",
    title: "Harden Session & Auth Cookie Security Flags",
    summary: "Set HttpOnly, Secure, and SameSite=Lax (or Strict) on all cookies returned by your app.",
    whyItMatters: "Cookies missing HttpOnly can be stolen via XSS, missing Secure leaks tokens over plain HTTP, and missing SameSite enables CSRF attacks.",
    verifySteps: [
      "Inspect Set-Cookie response headers in DevTools Network tab or curl -I.",
      "Re-run a TraceWard Posture Audit to confirm all cookies pass attribute checks.",
    ],
    snippets: {
      "Next.js": {
        label: "Next.js Route Handler Cookie Options",
        code: `response.cookies.set("session", token, {
  httpOnly: true,
  secure: process.env.NODE_ENV === "production",
  sameSite: "lax",
  path: "/",
  maxAge: 60 * 60 * 24 * 7,
});`,
      },
      Express: {
        label: "Express / express-session Cookie Config",
        code: `res.cookie("session", token, {
  httpOnly: true,
  secure: true,
  sameSite: "lax",
  path: "/",
  maxAge: 7 * 24 * 60 * 60 * 1000,
});`,
      },
      Nginx: {
        label: "Nginx proxy_cookie_flags",
        code: `proxy_cookie_flags ~ httponly secure samesite=lax;`,
      },
      Generic: {
        label: "Recommended Set-Cookie Header",
        code: `Set-Cookie: session=...; Path=/; HttpOnly; Secure; SameSite=Lax`,
      },
    },
  },

  "rotate-leaked-secret": {
    slug: "rotate-leaked-secret",
    title: "Remove & Rotate Exposed Client-Side Secrets",
    summary: "Immediately revoke exposed API keys/tokens found in HTML responses and move them strictly to server environment variables.",
    whyItMatters: "Any secret rendered in public HTML or JS bundles can be scraped automatically within seconds by bots and used to hijack cloud, payment, or AI quotas.",
    verifySteps: [
      "Revoke and regenerate the exposed key from your provider dashboard immediately.",
      "Move the secret to a server-only API route or environment variable (never NEXT_PUBLIC_*).",
      "Deploy and re-scan with TraceWard to verify the HTML response is clean.",
    ],
    snippets: {
      "Next.js": {
        label: "Move Secret to Server Route Handler",
        code: `// Bad: process.env.NEXT_PUBLIC_STRIPE_SECRET inside client HTML/JS
// Good: Keep secret in .env without NEXT_PUBLIC_ and read only in /api/* routes
const apiKey = process.env.INTERNAL_SERVICE_SECRET;`,
      },
      Express: {
        label: "Backend Proxy Pattern",
        code: `app.post("/api/proxy", async (req, res) => {
  const upstream = await fetch("https://api.service.com/v1/data", {
    headers: { Authorization: \`Bearer \${process.env.SERVICE_SECRET}\` },
  });
  res.status(upstream.status).send(await upstream.text());
});`,
      },
      Generic: {
        label: "Secret Incident Checklist",
        code: `1. Revoke the leaked token immediately (do not just delete it from code).
2. Remove from HTML/client bundles and scrub git history if committed.
3. Re-scan to verify the secret signature no longer appears.`,
      },
    },
  },

  "fix-mixed-content": {
    slug: "fix-mixed-content",
    title: "Eliminate Mixed Content & Add Subresource Integrity",
    summary: "Serve all scripts/frames over HTTPS and add cryptographic integrity hashes to third-party CDN scripts.",
    whyItMatters: "Plain http:// scripts on HTTPS pages allow MitM tampering, and unverified CDN scripts without SRI expose users if a CDN is compromised.",
    verifySteps: [
      "Replace http:// script/iframe URLs with https://.",
      "Add integrity=\"sha384-...\" and crossOrigin=\"anonymous\" to external CDN <script> tags.",
    ],
    snippets: {
      "Next.js": {
        label: "HTTPS + SRI Script Example",
        code: `<script
  src="https://cdn.example.com/lib.min.js"
  integrity="sha384-REPLACE_WITH_SHA384_HASH"
  crossOrigin="anonymous"
/>`,
      },
      Generic: {
        label: "Upgrade Insecure Requests via CSP",
        code: `Content-Security-Policy: upgrade-insecure-requests;`,
      },
    },
  },

  "add-security-txt": {
    slug: "add-security-txt",
    title: "Publish /.well-known/security.txt (RFC 9116)",
    summary: "Provide a standard security contact file so ethical researchers can responsibly report vulnerabilities.",
    whyItMatters: "Without security.txt, researchers who find a bug in your site often have no fast contact path to warn you before exploitation.",
    verifySteps: [
      "Visit https://yourdomain.com/.well-known/security.txt and verify HTTP 200.",
    ],
    snippets: {
      "Next.js": {
        label: "public/.well-known/security.txt",
        code: `Contact: mailto:security@yourdomain.com
Expires: 2027-12-31T23:59:59.000Z
Preferred-Languages: en
Canonical: https://yourdomain.com/.well-known/security.txt`,
      },
      Nginx: {
        label: "Nginx /.well-known/security.txt",
        code: `location = /.well-known/security.txt {
  default_type text/plain;
  return 200 "Contact: mailto:security@yourdomain.com\\nExpires: 2027-12-31T23:59:59Z\\n";
}`,
      },
      Generic: {
        label: "RFC 9116 Template",
        code: `Contact: mailto:security@yourdomain.com
Expires: 2027-12-31T23:59:59.000Z
Preferred-Languages: en`,
      },
    },
  },

  "restrict-api-docs": {
    slug: "restrict-api-docs",
    title: "Restrict Public API Schemas & Debug Endpoints",
    summary: "Disable or authenticate OpenAPI/Swagger, Actuator, and backup files in production.",
    whyItMatters: "Unauthenticated OpenAPI specs, Spring Actuator dumps, and backup SQL files hand attackers an exact blueprint of every internal endpoint and credential.",
    verifySteps: [
      "Confirm /swagger.json, /openapi.json, /actuator/env, and backup paths return 404 or 401/403.",
    ],
    snippets: {
      Nginx: {
        label: "Block Internal Specs & Backups",
        code: `location ~* ^/(swagger\\.json|openapi\\.json|actuator|backup\\.sql|\\.DS_Store) {
  return 404;
}`,
      },
      Express: {
        label: "Gate Swagger Behind Non-Prod Check",
        code: `if (process.env.NODE_ENV !== "production") {
  app.use("/swagger.json", swaggerSpecHandler);
}`,
      },
      Generic: {
        label: "Production Lockdown Checklist",
        code: `1. Disable Swagger/OpenAPI JSON on public production origins or require auth.
2. Delete backup SQL/config files from web roots immediately.`,
      },
    },
  },

  "prevent-price-tampering": {
    slug: "prevent-price-tampering",
    title: "Prevent Client-Side Price & Quantity Tampering",
    summary: "Never accept product prices, totals, discounts, or balances from the browser — always look up prices from your database on the server.",
    whyItMatters: "Any user can open browser DevTools or intercept POST requests to change $99.00 into $0.01 or quantity -5. Only server-side catalog lookup stops checkout manipulation.",
    verifySteps: [
      "Remove hidden price/total/role inputs from public forms; send only SKU/productId and positive integer quantity.",
      "Recompute subtotal, tax, and discount strictly on the server and report anomalies to TraceWard.",
    ],
    snippets: {
      "Next.js": {
        label: "Server-Authoritative Checkout Helper",
        code: `// Only accept productId & integer quantity >= 1 from req.body
export async function handleCheckout(items: Array<{ id: string; qty: number }>, userIp: string) {
  for (const item of items) {
    if (!Number.isInteger(item.qty) || item.qty < 1 || item.qty > 50) {
      await reportSecurityEvent({ eventType: "security.price_tampering", sourceIp: userIp, path: "/api/checkout", metadata: { qty: item.qty } });
      throw new Error("Invalid quantity");
    }
  }
  // Look up real prices in DB — NEVER read price/total from req.body!
  const dbPrices = await getCatalogPricesFromDb(items.map((i) => i.id));
  return computeServerTotal(dbPrices, items);
}`,
      },
      Express: {
        label: "Express Price Tampering Guard",
        code: `app.post("/api/checkout", async (req, res) => {
  const { productId, qty, clientPrice } = req.body;
  const serverProduct = await db.findProduct(productId);
  if (!serverProduct || !Number.isInteger(qty) || qty < 1) return res.status(400).end();
  if (typeof clientPrice === "number" && clientPrice !== serverProduct.price) {
    reportSecurityEvent({ eventType: "security.price_tampering", sourceIp: req.ip, path: req.path, metadata: { clientAmount: clientPrice, serverAmount: serverProduct.price } });
    return res.status(403).json({ error: "Price mismatch rejected" });
  }
  // Charge serverProduct.price * qty
});`,
      },
      Generic: {
        label: "Checkout Tampering Rules",
        code: `1. Only accept item ID + positive integer quantity from the client.
2. Fetch price, currency, and discount eligibility from your database or Stripe Price ID.
3. Reject negative quantities and log mismatches to TraceWard.`,
      },
    },
  },

  "prevent-idor-access": {
    slug: "prevent-idor-access",
    title: "Enforce Object Ownership (Stop IDOR & Privilege Escalation)",
    summary: "Scope every database read/update by the authenticated session user's ID and explicitly allowlist writable fields.",
    whyItMatters: "If /api/orders/104 only checks that a user is logged in without checking order.userId === session.userId, attackers can loop IDs and read or modify other users' accounts.",
    verifySteps: [
      "Audit every route taking :id (orders, accounts, invoices, users) and verify WHERE id = ? AND user_id = session.userId.",
      "Allowlist req.body fields so attackers cannot inject role: 'admin', isAdmin: true, or balance.",
    ],
    snippets: {
      "Next.js": {
        label: "Next.js Ownership & Mass-Assignment Guard",
        code: `// Enforce ownership on every record lookup
const record = await db.order.findFirst({ where: { id: orderId, userId: session.user.id } });
if (!record) {
  await reportSecurityEvent({ eventType: "security.idor_attempt", sourceIp: ip, actor: session.user.email, path: request.url, statusCode: 403 });
  return NextResponse.json({ error: "Forbidden" }, { status: 403 });
}`,
      },
      Express: {
        label: "Express IDOR + Role Injection Guard",
        code: `const FORBIDDEN_FIELDS = ["role", "isAdmin", "is_platform_admin", "balance", "credits"];
app.use((req, res, next) => {
  if (req.body && FORBIDDEN_FIELDS.some((k) => k in req.body)) {
    reportSecurityEvent({ eventType: "security.mass_assignment", sourceIp: req.ip, path: req.path, statusCode: 403 });
    return res.status(403).json({ error: "Protected field rejected" });
  }
  next();
});`,
      },
      Generic: {
        label: "Authorization Checklist",
        code: `1. Never trust userId/ownerId/role from request body or hidden inputs.
2. Always filter SQL/ORM queries by session.userId on the server.
3. Use unpredictable UUIDs instead of sequential integers where feasible.`,
      },
    },
  },

  "fix-form-csrf-cache": {
    slug: "fix-form-csrf-cache",
    title: "Protect Forms With HTTPS Actions, CSRF Tokens & No-Store Cache",
    summary: "Ensure forms post over HTTPS with anti-CSRF protection and mark sensitive auth/checkout pages Cache-Control: no-store.",
    whyItMatters: "Without Cache-Control: no-store on login/account/checkout routes, shared browsers or proxies can cache sensitive views, while GET/HTTP forms expose passwords or tokens in transit and history logs.",
    verifySteps: [
      "Verify /login, /account, /checkout, and /admin return Cache-Control: no-store, private.",
      "Ensure forms use method='POST' over HTTPS with SameSite cookies or CSRF tokens.",
    ],
    snippets: {
      "Next.js": {
        label: "Middleware Cache-Control for Sensitive Pages",
        code: `if (/^\\/(login|checkout|account|admin)/.test(request.nextUrl.pathname)) {
  response.headers.set("Cache-Control", "no-store, no-cache, must-revalidate, private");
}`,
      },
      Express: {
        label: "Express No-Store + CSRF Middleware",
        code: `app.use(["/login", "/checkout", "/account", "/admin"], (_req, res, next) => {
  res.setHeader("Cache-Control", "no-store, private");
  next();
});`,
      },
      Nginx: {
        label: "Nginx Sensitive Route Cache Policy",
        code: `location ~* ^/(login|checkout|account|admin) {
  add_header Cache-Control "no-store, no-cache, must-revalidate, private" always;
}`,
      },
      Generic: {
        label: "HTTP Cache Header",
        code: `Cache-Control: no-store, private`,
      },
    },
  },

  "secure-admin-routes": {
    slug: "secure-admin-routes",
    title: "Lock Down Unauthenticated Admin & Data Endpoints",
    summary: "Require server-side session authentication and admin role checks on /admin, /api/users, /api/orders, and internal endpoints.",
    whyItMatters: "Client-side UI redirects do not protect API routes or SSR admin pages — anonymous requests must receive HTTP 401/403 before any data or admin markup is returned.",
    verifySteps: [
      "Test curl https://yourdomain.com/api/users without cookies and confirm HTTP 401 or 403.",
    ],
    snippets: {
      "Next.js": {
        label: "Enforce Auth Inside Route Handler",
        code: `const user = await requireAuthUser();
if (!user.isAdmin) {
  return NextResponse.json({ error: "Forbidden" }, { status: 403 });
}`,
      },
      Express: {
        label: "Require Auth Middleware Before Admin/User Routes",
        code: `app.use(["/admin", "/api/users", "/api/orders"], requireAuthenticatedUser, requireAdminRole);`,
      },
      Generic: {
        label: "Server Auth Rule",
        code: `Always validate authentication and RBAC on the server inside every handler — never rely solely on hiding buttons in frontend JS.`,
      },
    },
  },
};

export function getFixGuide(slug: string, preferredStack = "Generic"): {
  guide: FixGuide;
  primarySnippet: { label: string; code: string };
} {
  const guide = GUIDES[slug] ?? GUIDES["harden-browser-headers"];
  const primarySnippet =
    guide.snippets[preferredStack] ??
    guide.snippets["Generic"] ??
    Object.values(guide.snippets)[0];
  return { guide, primarySnippet };
}

export function listAllFixGuides(): FixGuide[] {
  return Object.values(GUIDES);
}
