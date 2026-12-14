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
