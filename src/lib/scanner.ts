import dns from "node:dns/promises";
import tls from "node:tls";
import { type DbClient, getDb, withTransaction } from "./db";
import { publishWorkspaceEvent } from "./event-bus";
import { newId, safeJsonStringify, truncateStr } from "./security";
import { assertSafePublicUrl, safeFetch } from "./ssrf";

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export interface RawFinding {
  code: string;
  title: string;
  category: string;
  severity: Severity;
  evidence: string;
  remediationSlug: string;
}

interface TlsInspection {
  ok: boolean;
  authorized: boolean;
  authorizationError?: string;
  daysRemaining?: number;
  validTo?: string;
  issuer?: string;
  protocol?: string | null;
  error?: string;
}

const SEVERITY_WEIGHT: Record<Severity, number> = {
  critical: 25,
  high: 15,
  medium: 8,
  low: 3,
  info: 0,
};

export function calculateSecurityScore(
  findings: Array<{ severity: string; status: string }>,
  incidents: Array<{ severity: string; status: string }>
): number {
  let penalty = 0;
  for (const f of findings) {
    if (f.status !== "open") continue;
    penalty += SEVERITY_WEIGHT[f.severity as Severity] ?? 0;
  }
  for (const inc of incidents) {
    if (inc.status !== "open" && inc.status !== "investigating") continue;
    penalty += SEVERITY_WEIGHT[inc.severity as Severity] ?? 0;
  }
  return Math.max(0, Math.min(100, 100 - penalty));
}

export async function recalculateAssetScore(
  assetId: string,
  client?: DbClient
): Promise<number> {
  const db = client ?? (await getDb());
  const findings = await db
    .prepare("SELECT severity, status FROM findings WHERE asset_id = ?")
    .all<{ severity: string; status: string }>(assetId);
  const incidents = await db
    .prepare("SELECT severity, status FROM incidents WHERE asset_id = ?")
    .all<{ severity: string; status: string }>(assetId);
  const score = calculateSecurityScore(findings, incidents);
  await db.prepare("UPDATE assets SET security_score = ? WHERE id = ?").run(score, assetId);
  return score;
}

function withTimeout<T>(promise: Promise<T>, ms: number, fallback: T): Promise<T> {
  return new Promise((resolve) => {
    const timer = setTimeout(() => resolve(fallback), ms);
    promise
      .then((val) => {
        clearTimeout(timer);
        resolve(val);
      })
      .catch(() => {
        clearTimeout(timer);
        resolve(fallback);
      });
  });
}

async function inspectTls(hostname: string, port = 443, pinnedIp?: string): Promise<TlsInspection> {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (result: TlsInspection) => {
      if (settled) return;
      settled = true;
      resolve(result);
    };

    try {
      const socket = tls.connect(
        {
          host: pinnedIp || hostname,
          port,
          servername: hostname,
          rejectUnauthorized: false,
          timeout: 6000,
        },
        () => {
          try {
            const cert = socket.getPeerCertificate(false);
            const protocol = socket.getProtocol();
            const authorized = socket.authorized;
            const authorizationError = socket.authorizationError
              ? String(socket.authorizationError)
              : undefined;

            let daysRemaining: number | undefined;
            if (cert && cert.valid_to) {
              const expiryMs = Date.parse(cert.valid_to);
              if (!Number.isNaN(expiryMs)) {
                daysRemaining = Math.floor((expiryMs - Date.now()) / (1000 * 60 * 60 * 24));
              }
            }

            const issuer =
              typeof cert?.issuer?.O === "string"
                ? cert.issuer.O
                : typeof cert?.issuer?.CN === "string"
                  ? cert.issuer.CN
                  : undefined;

            socket.end();
            finish({
              ok: Boolean(cert && cert.valid_to),
              authorized,
              authorizationError,
              daysRemaining,
              validTo: cert?.valid_to,
              issuer,
              protocol,
            });
          } catch (err) {
            socket.destroy();
            finish({
              ok: false,
              authorized: false,
              error: err instanceof Error ? err.message : "TLS inspection error",
            });
          }
        }
      );

      socket.setTimeout(6000, () => {
        socket.destroy();
        finish({ ok: false, authorized: false, error: "TLS connection timed out" });
      });

      socket.on("error", (err) => {
        socket.destroy();
        finish({
          ok: false,
          authorized: false,
          error: err instanceof Error ? err.message : "TLS handshake failed",
        });
      });
    } catch (err) {
      finish({
        ok: false,
        authorized: false,
        error: err instanceof Error ? err.message : "TLS init error",
      });
    }
  });
}

function getRootDomain(hostname: string): string {
  const parts = hostname.split(".").filter(Boolean);
  if (parts.length <= 2) return hostname;
  return parts.slice(-2).join(".");
}

export function htmlContainsVerificationToken(html: string, verifyToken: string): boolean {
  if (!html || !verifyToken) return false;
  const escaped = verifyToken.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const metaPatternA = new RegExp(
    `<meta[^>]*name=["']traceward-verification["'][^>]*content=["'][^"']*${escaped}[^"']*["']`,
    "i"
  );
  const metaPatternB = new RegExp(
    `<meta[^>]*content=["'][^"']*${escaped}[^"']*["'][^>]*name=["']traceward-verification["']`,
    "i"
  );
  return metaPatternA.test(html) || metaPatternB.test(html);
}

export function hasPublicScanOptIn(html: string, headers: Headers): boolean {
  const optHeader = headers.get("x-traceward-public-scan")?.toLowerCase();
  if (optHeader === "allow" || optHeader === "true") return true;
  if (headers.get("x-traceward-verify")) return true;
  return (
    /<meta[^>]*name=["']traceward-public-scan["'][^>]*content=["']allow["']/i.test(html) ||
    /<meta[^>]*content=["']allow["'][^>]*name=["']traceward-public-scan["']/i.test(html) ||
    /<meta[^>]*name=["']traceward-verification["']/i.test(html)
  );
}

export function scoreToGrade(score: number): string {
  if (score >= 95) return "A+";
  if (score >= 88) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 40) return "D";
  return "F";
}

export function inspectSetCookieHeaders(setCookieValues: string[], isHttps: boolean): RawFinding[] {
  if (setCookieValues.length === 0) return [];

  const issues: string[] = [];
  let hasHighRiskMissingFlag = false;

  for (const raw of setCookieValues.slice(0, 12)) {
    const cookieName = raw.split("=", 1)[0]?.trim() || "cookie";
    const lower = raw.toLowerCase();
    const looksSensitive = /(sess|auth|token|jwt|sid|csrf|login|user)/i.test(cookieName);
    const missing: string[] = [];

    if (isHttps && !lower.includes("; secure") && !lower.endsWith("secure")) {
      missing.push("Secure");
    }
    if (looksSensitive && !lower.includes("httponly")) {
      missing.push("HttpOnly");
      hasHighRiskMissingFlag = true;
    }
    if (!lower.includes("samesite=")) {
      missing.push("SameSite");
    }
    if (missing.length > 0) {
      issues.push(`${cookieName} missing ${missing.join("/")}`);
    }
  }

  if (issues.length === 0) return [];

  return [
    {
      code: "cookie-security-flags",
      title: "Cookies missing recommended security flags",
      category: "Session & Cookies",
      severity: hasHighRiskMissingFlag ? "medium" : "low",
      evidence: issues.slice(0, 4).join("; "),
      remediationSlug: "harden-cookies",
    },
  ];
}

const HTML_SECRET_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: "AWS Access Key ID", regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: "Stripe Live Secret Key", regex: /\bsk_live_[0-9a-zA-Z]{16,}\b/ },
  { label: "GitHub Personal Access Token", regex: /\b(?:ghp|github_pat)_[0-9a-zA-Z_]{20,}\b/ },
  { label: "Slack Bot Token", regex: /\bxox[bpa]-[0-9A-Za-z-]{16,}\b/ },
  { label: "Private Key Block", regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
];

export function inspectHtmlSecurity(html: string, pageOrigin: string): RawFinding[] {
  if (!html) return [];
  const findings: RawFinding[] = [];
  const isHttps = pageOrigin.startsWith("https://");

  // 1. Accidental client secret leak scan
  const matchedLabels = HTML_SECRET_PATTERNS.filter((p) => p.regex.test(html)).map((p) => p.label);
  if (matchedLabels.length > 0) {
    findings.push({
      code: "leaked-client-secret",
      title: "Potential secret or private key exposed in public HTML",
      category: "Information Disclosure",
      severity: "critical",
      evidence: `Detected signature(s) in HTML response: ${matchedLabels.join(", ")}.`,
      remediationSlug: "rotate-leaked-secret",
    });
  }

  // 2. Mixed content (<script src="http://..."> or <iframe src="http://..."> on HTTPS page)
  if (isHttps) {
    const mixedMatch = html.match(/<(?:script|iframe)\b[^>]*\bsrc=["'](http:\/\/[^"'>\s]+)["']/i);
    if (mixedMatch) {
      findings.push({
        code: "mixed-content",
        title: "Active mixed content (http:// script or iframe on HTTPS page)",
        category: "Transport Security",
        severity: "high",
        evidence: `Found insecure resource reference: ${truncateStr(mixedMatch[1], 160)}`,
        remediationSlug: "fix-mixed-content",
      });
    }
  }

  // 3. External third-party scripts missing Subresource Integrity (integrity=)
  const scriptTags = html.match(/<script\b[^>]*\bsrc=["']https?:\/\/[^"'>\s]+["'][^>]*>/gi) ?? [];
  const missingSriHosts: string[] = [];
  for (const tag of scriptTags.slice(0, 20)) {
    const srcMatch = tag.match(/\bsrc=["'](https?:\/\/[^"'>\s]+)["']/i);
    if (!srcMatch) continue;
    try {
      const scriptUrl = new URL(srcMatch[1]);
      if (scriptUrl.origin !== pageOrigin && !/\bintegrity=/i.test(tag)) {
        missingSriHosts.push(scriptUrl.hostname);
      }
    } catch {
      // Ignore malformed script URL
    }
  }

  if (missingSriHosts.length > 0) {
    const uniqueHosts = Array.from(new Set(missingSriHosts)).slice(0, 4);
    findings.push({
      code: "missing-sri",
      title: "Third-party script tags missing Subresource Integrity (SRI)",
      category: "Supply Chain",
      severity: "low",
      evidence: `External script(s) without integrity attribute on: ${uniqueHosts.join(", ")}`,
      remediationSlug: "fix-mixed-content",
    });
  }

  return findings;
}

const PRIORITY_ROUTE_RE =
  /\/(login|signin|signup|register|pricing|checkout|cart|pay|billing|account|profile|settings|admin|dashboard|orders|users|invoices)\b/i;
const IGNORED_EXT_RE =
  /\.(?:png|jpe?g|gif|webp|svg|ico|css|js|mjs|map|woff2?|ttf|eot|pdf|zip|gz|xml|txt|json)$/i;

export function discoverSameOriginPages(
  origin: string,
  homepageHtml: string,
  sitemapXml = "",
  maxPages = 15
): string[] {
  const discovered = new Map<string, string>();

  const registerCandidate = (rawHref: string) => {
    const trimmed = rawHref.trim();
    if (
      !trimmed ||
      trimmed.startsWith("#") ||
      trimmed.startsWith("mailto:") ||
      trimmed.startsWith("tel:") ||
      trimmed.startsWith("javascript:")
    ) {
      return;
    }
    try {
      const parsed = new URL(trimmed, origin);
      if (parsed.origin !== origin) return;
      if (IGNORED_EXT_RE.test(parsed.pathname)) return;
      if (/\/(?:logout|signout)\b/i.test(parsed.pathname)) return;
      const normalizedPath = parsed.pathname === "/" ? "/" : parsed.pathname.replace(/\/+$/, "");
      if (normalizedPath === "/") return;
      const cleanUrl = `${origin}${normalizedPath}${parsed.search}`;
      if (!discovered.has(normalizedPath)) {
        discovered.set(normalizedPath, cleanUrl);
      }
    } catch {
      // Ignore malformed hrefs
    }
  };

  if (sitemapXml) {
    const locMatches = sitemapXml.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi);
    for (const m of locMatches) {
      registerCandidate(m[1] ?? "");
      if (discovered.size >= 80) break;
    }
  }

  if (homepageHtml) {
    const hrefMatches = homepageHtml.matchAll(/<a\b[^>]*\bhref=["']([^"']+)["']/gi);
    for (const m of hrefMatches) {
      registerCandidate(m[1] ?? "");
      if (discovered.size >= 120) break;
    }
  }

  const allPaths = Array.from(discovered.entries());
  allPaths.sort(([pathA], [pathB]) => {
    const pA = PRIORITY_ROUTE_RE.test(pathA) ? 0 : 1;
    const pB = PRIORITY_ROUTE_RE.test(pathB) ? 0 : 1;
    return pA - pB || pathA.localeCompare(pathB);
  });

  return allPaths.slice(0, Math.max(0, maxPages - 1)).map(([, u]) => u);
}

const TAMPERABLE_FIELD_RE =
  /^(?:price|unit_?price|amount|total|subtotal|discount|coupon_?amount|currency|role|is_?admin|admin|plan|tier|credits|balance|user_?id|owner_?id|account_?id)$/i;

export function inspectHtmlFormsAndClientRisks(html: string, pagePath: string): RawFinding[] {
  if (!html) return [];
  const findings: RawFinding[] = [];
  const formMatches = html.match(/<form\b[\s\S]*?<\/form>/gi) ?? [];

  let hasInsecureAction = false;
  let hasSensitiveGet = false;
  let hasPostMissingCsrf = false;
  const tamperableFields = new Set<string>();

  for (const formHtml of formMatches.slice(0, 20)) {
    const tagMatch = formHtml.match(/^<form\b([^>]*)>/i);
    const attrs = tagMatch?.[1] ?? "";
    const methodMatch = attrs.match(/\bmethod=["']?([a-z]+)["']?/i);
    const method = (methodMatch?.[1] ?? "get").toLowerCase();
    const actionMatch = attrs.match(/\baction=["']([^"']+)["']/i);
    const action = actionMatch?.[1] ?? "";

    if (/^http:\/\//i.test(action)) {
      hasInsecureAction = true;
    }

    const hasPasswordInput = /<input\b[^>]*\btype=["']?password["']?/i.test(formHtml);
    if (method === "get" && hasPasswordInput) {
      hasSensitiveGet = true;
    }

    if (method === "post") {
      const hasCsrfField =
        /<input\b[^>]*\bname=["'][^"']*(?:csrf|_token|xsrf|authenticity_token|__requestverificationtoken)[^"']*["']/i.test(
          formHtml
        );
      if (!hasCsrfField && !action.includes("/api/auth")) {
        hasPostMissingCsrf = true;
      }
    }

    const inputMatches = formHtml.matchAll(/<input\b([^>]*)>/gi);
    for (const m of inputMatches) {
      const inputAttrs = m[1] ?? "";
      const isHidden = /\btype=["']?hidden["']?/i.test(inputAttrs);
      const nameMatch = inputAttrs.match(/\bname=["']([^"']+)["']/i);
      const fieldName = nameMatch?.[1]?.trim();
      if (fieldName && (isHidden || /^(?:price|amount|total|role|is_?admin|credits|balance|user_?id|owner_?id)$/i.test(fieldName)) && TAMPERABLE_FIELD_RE.test(fieldName)) {
        tamperableFields.add(fieldName);
      }
    }
  }

  if (hasInsecureAction) {
    findings.push({
      code: "form-insecure-action",
      title: "Form submits credentials or data over unencrypted HTTP",
      category: "Transport Security",
      severity: "high",
      evidence: `Found <form action="http://..."> on ${pagePath}.`,
      remediationSlug: "fix-form-csrf-cache",
    });
  }

  if (hasSensitiveGet) {
    findings.push({
      code: "sensitive-get-form",
      title: "Password form uses HTTP GET method (exposes secrets in URL)",
      category: "Authentication",
      severity: "high",
      evidence: `Password input inside GET form on ${pagePath}.`,
      remediationSlug: "fix-form-csrf-cache",
    });
  }

  if (hasPostMissingCsrf) {
    findings.push({
      code: "form-csrf-missing",
      title: "POST form lacks explicit anti-CSRF token field",
      category: "Access Control",
      severity: "medium",
      evidence: `POST form without recognizable CSRF token input on ${pagePath} (ensure SameSite cookies or custom anti-CSRF headers are enforced server-side).`,
      remediationSlug: "fix-form-csrf-cache",
    });
  }

  if (tamperableFields.size > 0) {
    findings.push({
      code: "client-tamperable-field",
      title: "Client-side price, role, or ownership field exposed in HTML form",
      category: "Business Logic",
      severity: "high",
      evidence: `Form on ${pagePath} contains browser-editable field(s): ${Array.from(tamperableFields).slice(0, 6).join(", ")}. Attacker can modify these in DevTools unless server recomputes/verifies from DB/session.`,
      remediationSlug: "prevent-price-tampering",
    });
  }

  return findings;
}

export function inspectSensitivePageCache(pagePath: string, headers: Headers): RawFinding | null {
  if (!PRIORITY_ROUTE_RE.test(pagePath)) return null;
  const cacheControl = (headers.get("cache-control") ?? "").toLowerCase();
  if (!cacheControl.includes("no-store") && !cacheControl.includes("private")) {
    return {
      code: "sensitive-page-cached",
      title: "Sensitive auth, checkout, or account page missing Cache-Control: no-store",
      category: "Session & Cookies",
      severity: "medium",
      evidence: `${pagePath} returned Cache-Control "${headers.get("cache-control") ?? "(missing)"}" — shared proxies or browser back cache may retain sensitive pages.`,
      remediationSlug: "fix-form-csrf-cache",
    };
  }
  return null;
}

export interface PassiveAuditResult {
  finalUrl: string;
  origin: string;
  hostname: string;
  responseMs: number;
  sslDaysRemaining: number | null;
  htmlBody: string;
  findings: RawFinding[];
  score: number;
  grade: string;
  checksSummary: Record<string, unknown>;
}

export async function runPassiveAudit(rawUrl: string): Promise<PassiveAuditResult> {
  const findings: RawFinding[] = [];
  const checksSummary: Record<string, unknown> = {};

  const validated = await assertSafePublicUrl(rawUrl);
  const targetUrl = validated.url;
  const hostname = targetUrl.hostname;
  checksSummary.resolvedIps = validated.resolvedIps;

  const startedMs = Date.now();
  const mainRes = await safeFetch(targetUrl.toString(), { method: "GET" });
  const responseMs = Math.max(1, Date.now() - startedMs);
  checksSummary.httpStatus = mainRes.status;
  checksSummary.finalUrl = mainRes.finalUrl;
  checksSummary.responseMs = responseMs;

  const finalParsed = new URL(mainRes.finalUrl);
  const isHttps = finalParsed.protocol === "https:";
  if (!isHttps) {
    findings.push({
      code: "no-https",
      title: "Website does not enforce HTTPS",
      category: "Transport Security",
      severity: "critical",
      evidence: `Final URL resolved to ${mainRes.finalUrl} without HTTPS.`,
      remediationSlug: "enable-https-hsts",
    });
  }

  // TLS inspection on port 443 using pinned IP to prevent DNS rebinding
  const tlsPort = finalParsed.port ? Number(finalParsed.port) : 443;
  const tlsRes = await inspectTls(hostname, isHttps ? tlsPort : 443, validated.resolvedIps[0]);
  checksSummary.tls = tlsRes;
  const sslDaysRemaining = typeof tlsRes.daysRemaining === "number" ? tlsRes.daysRemaining : null;

  if (!tlsRes.ok) {
    findings.push({
      code: "tls-unavailable",
      title: "TLS/HTTPS connection failed",
      category: "Transport Security",
      severity: "critical",
      evidence: tlsRes.error ?? "Unable to establish TLS connection on port 443.",
      remediationSlug: "tls-certificate",
    });
  } else {
    if (!tlsRes.authorized) {
      findings.push({
        code: "tls-untrusted",
        title: "Untrusted or invalid TLS certificate",
        category: "Transport Security",
        severity: "critical",
        evidence: `Certificate failed trust validation: ${tlsRes.authorizationError ?? "unknown error"}`,
        remediationSlug: "tls-certificate",
      });
    }
    if (typeof tlsRes.daysRemaining === "number") {
      if (tlsRes.daysRemaining <= 0) {
        findings.push({
          code: "tls-expired",
          title: "TLS certificate has expired",
          category: "Transport Security",
          severity: "critical",
          evidence: `Certificate expired (${tlsRes.validTo}).`,
          remediationSlug: "tls-certificate",
        });
      } else if (tlsRes.daysRemaining <= 14) {
        findings.push({
          code: "tls-expiring-soon",
          title: "TLS certificate expires soon",
          category: "Transport Security",
          severity: "high",
          evidence: `Certificate expires in ${tlsRes.daysRemaining} day(s) (${tlsRes.validTo}).`,
          remediationSlug: "tls-certificate",
        });
      }
    }
    if (tlsRes.protocol === "TLSv1" || tlsRes.protocol === "TLSv1.1") {
      findings.push({
        code: "tls-legacy-protocol",
        title: `Deprecated TLS protocol negotiated (${tlsRes.protocol})`,
        category: "Transport Security",
        severity: "high",
        evidence: `Server negotiated ${tlsRes.protocol}; require TLS 1.2 or TLS 1.3.`,
        remediationSlug: "tls-certificate",
      });
    }
  }

  // Security headers check
  const h = mainRes.headers;
  if (!h.get("strict-transport-security")) {
    findings.push({
      code: "missing-hsts",
      title: "Missing Strict-Transport-Security (HSTS) header",
      category: "HTTP Headers",
      severity: "medium",
      evidence: "Response did not include Strict-Transport-Security.",
      remediationSlug: "enable-https-hsts",
    });
  }
  if (!h.get("content-security-policy")) {
    findings.push({
      code: "missing-csp",
      title: "Missing Content-Security-Policy (CSP) header",
      category: "HTTP Headers",
      severity: "medium",
      evidence: "Response did not include Content-Security-Policy.",
      remediationSlug: "add-csp",
    });
  }
  if (!h.get("x-content-type-options")) {
    findings.push({
      code: "missing-xcto",
      title: "Missing X-Content-Type-Options: nosniff",
      category: "HTTP Headers",
      severity: "low",
      evidence: "Response lacked X-Content-Type-Options header.",
      remediationSlug: "harden-browser-headers",
    });
  }
  const csp = h.get("content-security-policy") ?? "";
  if (!h.get("x-frame-options") && !csp.toLowerCase().includes("frame-ancestors")) {
    findings.push({
      code: "missing-clickjacking-protection",
      title: "Missing clickjacking protection (X-Frame-Options / frame-ancestors)",
      category: "HTTP Headers",
      severity: "medium",
      evidence: "Neither X-Frame-Options nor CSP frame-ancestors was set.",
      remediationSlug: "harden-browser-headers",
    });
  }
  if (!h.get("referrer-policy")) {
    findings.push({
      code: "missing-referrer-policy",
      title: "Missing Referrer-Policy header",
      category: "HTTP Headers",
      severity: "low",
      evidence: "Response lacked Referrer-Policy header.",
      remediationSlug: "harden-browser-headers",
    });
  }
  if (!h.get("permissions-policy")) {
    findings.push({
      code: "missing-permissions-policy",
      title: "Missing Permissions-Policy header",
      category: "HTTP Headers",
      severity: "info",
      evidence: "Response did not restrict browser features via Permissions-Policy.",
      remediationSlug: "harden-browser-headers",
    });
  }
  if (!h.get("cross-origin-opener-policy")) {
    findings.push({
      code: "missing-coop",
      title: "Missing Cross-Origin-Opener-Policy (COOP) header",
      category: "HTTP Headers",
      severity: "info",
      evidence: "Response lacked Cross-Origin-Opener-Policy isolation header.",
      remediationSlug: "harden-browser-headers",
    });
  }
  const poweredBy = h.get("x-powered-by");
  const serverHeader = h.get("server");
  if (poweredBy || (serverHeader && /\d+\.\d+/.test(serverHeader))) {
    findings.push({
      code: "server-banner-exposed",
      title: "Detailed server/framework version header exposed",
      category: "Information Disclosure",
      severity: "low",
      evidence: `Exposed headers: ${[
        poweredBy ? `X-Powered-By: ${poweredBy}` : "",
        serverHeader ? `Server: ${serverHeader}` : "",
      ]
        .filter(Boolean)
        .join(", ")}`,
      remediationSlug: "hide-server-banner",
    });
  }

  // Cookie security flag audit
  const setCookieValues =
    typeof h.getSetCookie === "function"
      ? h.getSetCookie()
      : h.get("set-cookie")
        ? [h.get("set-cookie") as string]
        : [];
  findings.push(...inspectSetCookieHeaders(setCookieValues, isHttps));

  // HTML client secret leak, mixed content, SRI, forms & sensitive page cache audit
  findings.push(...inspectHtmlSecurity(mainRes.bodyText, finalParsed.origin));
  findings.push(...inspectHtmlFormsAndClientRisks(mainRes.bodyText, finalParsed.pathname || "/"));
  const homeCacheFinding = inspectSensitivePageCache(finalParsed.pathname || "/", h);
  if (homeCacheFinding) findings.push(homeCacheFinding);

  // CORS Reflection Check + security.txt + DNS checks in parallel
  const rootDomain = getRootDomain(hostname);
  const [corsFinding, secTxtResult, txtRoot, dmarcRecords, caaRecords] = await Promise.all([
    safeFetch(mainRes.finalUrl, {
      method: "GET",
      headers: { Origin: "https://evil-check.example" },
      followRedirects: false,
      timeoutMs: 4500,
    })
      .then((corsRes) => {
        const acao = corsRes.headers.get("access-control-allow-origin");
        const acac = corsRes.headers.get("access-control-allow-credentials");
        if (acao === "https://evil-check.example" && acac?.toLowerCase() === "true") {
          return {
            code: "permissive-cors-credentials",
            title: "Dangerous CORS origin reflection with credentials enabled",
            category: "Access Control",
            severity: "high" as const,
            evidence:
              "Origin 'https://evil-check.example' was reflected in Access-Control-Allow-Origin alongside Access-Control-Allow-Credentials: true.",
            remediationSlug: "fix-cors",
          };
        }
        return null;
      })
      .catch(() => null),
    safeFetch(`${finalParsed.origin}/.well-known/security.txt`, {
      method: "GET",
      followRedirects: false,
      timeoutMs: 3500,
      maxBytes: 8192,
    })
      .then((r) => r.status === 200 && /contact:/i.test(r.bodyText))
      .catch(() => false),
    withTimeout(dns.resolveTxt(rootDomain), 4000, [] as string[][]),
    withTimeout(dns.resolveTxt(`_dmarc.${rootDomain}`), 4000, [] as string[][]),
    withTimeout(dns.resolveCaa(rootDomain), 4000, []),
  ]);

  if (corsFinding) findings.push(corsFinding);

  if (!secTxtResult) {
    findings.push({
      code: "missing-security-txt",
      title: "No /.well-known/security.txt contact policy",
      category: "Governance",
      severity: "info",
      evidence: `No valid RFC 9116 security.txt found at ${finalParsed.origin}/.well-known/security.txt.`,
      remediationSlug: "add-security-txt",
    });
  }

  const txtFlat = txtRoot.map((parts) => parts.join(""));
  const hasSpf = txtFlat.some((r) => r.toLowerCase().includes("v=spf1"));
  if (!hasSpf) {
    findings.push({
      code: "missing-spf",
      title: "Missing SPF DNS record",
      category: "DNS & Email Auth",
      severity: "low",
      evidence: `No v=spf1 TXT record found on ${rootDomain}.`,
      remediationSlug: "dns-email-security",
    });
  }

  const hasDmarc = dmarcRecords.some((parts) => parts.join("").toLowerCase().includes("v=dmarc1"));
  if (!hasDmarc) {
    findings.push({
      code: "missing-dmarc",
      title: "Missing DMARC DNS record",
      category: "DNS & Email Auth",
      severity: "medium",
      evidence: `No v=DMARC1 TXT record found at _dmarc.${rootDomain}.`,
      remediationSlug: "dns-email-security",
    });
  }

  checksSummary.dns = { hasSpf, hasDmarc, hasCaa: caaRecords.length > 0, hasSecurityTxt: secTxtResult };
  if (caaRecords.length === 0) {
    findings.push({
      code: "missing-caa",
      title: "No CAA record restricting SSL/TLS issuance",
      category: "DNS & Email Auth",
      severity: "info",
      evidence: `No CAA DNS record found on ${rootDomain}.`,
      remediationSlug: "dns-email-security",
    });
  }

  const score = calculateSecurityScore(
    findings.map((f) => ({ severity: f.severity, status: "open" })),
    []
  );

  return {
    finalUrl: mainRes.finalUrl,
    origin: finalParsed.origin,
    hostname,
    responseMs,
    sslDaysRemaining,
    htmlBody: mainRes.bodyText.slice(0, 131072),
    findings,
    score,
    grade: scoreToGrade(score),
    checksSummary,
  };
}

export async function runExternalScan(assetId: string, workspaceId: string): Promise<{
  scanRunId: string;
  score: number;
  findingsCount: number;
  checksSummary: Record<string, unknown>;
}> {
  const db = await getDb();
  const asset = await db
    .prepare("SELECT * FROM assets WHERE id = ? AND workspace_id = ?")
    .get<{
      id: string;
      workspace_id: string;
      name: string;
      base_url: string;
      hostname: string;
      verified_at: string | null;
    }>(assetId, workspaceId);

  if (!asset) {
    throw new Error("Asset not found.");
  }

  if (!asset.verified_at) {
    throw new Error(
      "VERIFICATION_REQUIRED: Verify domain ownership or connect your TraceWard API key before scanning so outsiders cannot probe or view another site's weaknesses."
    );
  }

  const scanRunId = newId("scan");
  const startedAt = new Date().toISOString();

  await db
    .prepare(
      "INSERT INTO scan_runs (id, asset_id, workspace_id, status, started_at) VALUES (?, ?, ?, 'running', ?)"
    )
    .run(scanRunId, asset.id, workspaceId, startedAt);

  try {
    const passive = await runPassiveAudit(asset.base_url);
    const findingsMap = new Map<string, RawFinding & { affectedPaths?: Set<string> }>();
    const addFinding = (f: RawFinding, pagePath?: string) => {
      const existing = findingsMap.get(f.code);
      if (!existing) {
        findingsMap.set(f.code, {
          ...f,
          affectedPaths: pagePath ? new Set([pagePath]) : undefined,
        });
      } else if (pagePath) {
        existing.affectedPaths ??= new Set();
        existing.affectedPaths.add(pagePath);
      }
    };

    for (const f of passive.findings) {
      addFinding(f, "/");
    }

    const auditedPaths: string[] = ["/"];

    // Multi-page same-origin crawl (authorized owner-only, capped at 15 pages)
    const origin = passive.origin;
    let sitemapXml = "";
    try {
      const smRes = await safeFetch(`${origin}/sitemap.xml`, {
        method: "GET",
        followRedirects: false,
        timeoutMs: 3500,
        maxBytes: 128 * 1024,
      });
      if (smRes.status === 200) {
        sitemapXml = smRes.bodyText;
      }
    } catch {
      // Optional sitemap
    }

    const extraPages = discoverSameOriginPages(origin, passive.htmlBody, sitemapXml, 15);
    for (let i = 0; i < extraPages.length; i += 4) {
      const batch = extraPages.slice(i, i + 4);
      await Promise.all(
        batch.map(async (pageUrl) => {
          try {
            const pageRes = await safeFetch(pageUrl, {
              method: "GET",
              followRedirects: true,
              timeoutMs: 4500,
              maxBytes: 150 * 1024,
            });
            const pUrl = new URL(pageRes.finalUrl);
            if (pUrl.origin !== origin) return;
            const pPath = pUrl.pathname || "/";
            auditedPaths.push(pPath);
            const isHttpsPage = pUrl.protocol === "https:";
            const ph = pageRes.headers;

            const pageCookies =
              typeof ph.getSetCookie === "function"
                ? ph.getSetCookie()
                : ph.get("set-cookie")
                  ? [ph.get("set-cookie") as string]
                  : [];
            for (const f of inspectSetCookieHeaders(pageCookies, isHttpsPage)) addFinding(f, pPath);
            for (const f of inspectHtmlSecurity(pageRes.bodyText, origin)) addFinding(f, pPath);
            for (const f of inspectHtmlFormsAndClientRisks(pageRes.bodyText, pPath)) addFinding(f, pPath);
            const cacheF = inspectSensitivePageCache(pPath, ph);
            if (cacheF) addFinding(cacheF, pPath);

            if (!ph.get("content-security-policy")) {
              addFinding(
                {
                  code: "missing-csp",
                  title: "Missing Content-Security-Policy (CSP) header",
                  category: "HTTP Headers",
                  severity: "medium",
                  evidence: "Response did not include Content-Security-Policy.",
                  remediationSlug: "add-csp",
                },
                pPath
              );
            }
          } catch {
            // Skip unreachable subpage safely
          }
        })
      );
    }

    // Passive unauthenticated access exposure checks on common sensitive endpoints
    const sensitiveEndpointPaths = [
      "/admin",
      "/api/users",
      "/api/orders",
      "/api/customers",
      "/api/invoices",
    ];
    for (const sp of sensitiveEndpointPaths) {
      if (auditedPaths.includes(sp)) continue;
      try {
        const epRes = await safeFetch(`${origin}${sp}`, {
          method: "GET",
          followRedirects: false,
          timeoutMs: 3000,
          maxBytes: 24 * 1024,
        });
        const ct = (epRes.headers.get("content-type") ?? "").toLowerCase();
        const body = epRes.bodyText.trim();
        const looksLikeUserDataJson =
          ct.includes("application/json") &&
          epRes.status === 200 &&
          (body.startsWith("[") || /"(?:email|users|orders|customers|invoices|phone|address)"\s*:/i.test(body));
        const looksLikeOpenAdminHtml =
          sp === "/admin" &&
          ct.includes("text/html") &&
          epRes.status === 200 &&
          !/type=["']password["']/i.test(body) &&
          /(dashboard|users|orders|admin panel|manage users)/i.test(body);

        if (looksLikeUserDataJson || looksLikeOpenAdminHtml) {
          addFinding({
            code: "unauthenticated-sensitive-route",
            title: "Sensitive admin or account endpoint accessible without authentication",
            category: "Access Control",
            severity: "critical",
            evidence: `${origin}${sp} returned HTTP 200 without auth cookies (${looksLikeUserDataJson ? "JSON data payload" : "open admin markup"}).`,
            remediationSlug: "secure-admin-routes",
          });
        }
      } catch {
        // Ignore blocked/timeout endpoint checks
      }
    }

    const uniqueAudited = Array.from(new Set(auditedPaths));
    const findings: RawFinding[] = Array.from(findingsMap.values()).map((entry) => {
      const paths = entry.affectedPaths ? Array.from(entry.affectedPaths) : [];
      if (paths.length > 1) {
        return {
          code: entry.code,
          title: entry.title,
          category: entry.category,
          severity: entry.severity,
          evidence: `${entry.evidence} (Affected pages: ${paths.slice(0, 5).join(", ")}${paths.length > 5 ? ` +${paths.length - 5} more` : ""})`,
          remediationSlug: entry.remediationSlug,
        };
      }
      return {
        code: entry.code,
        title: entry.title,
        category: entry.category,
        severity: entry.severity,
        evidence: entry.evidence,
        remediationSlug: entry.remediationSlug,
      };
    });

    const checksSummary: Record<string, unknown> = {
      ...passive.checksSummary,
      verifiedDomain: true,
      pagesAudited: uniqueAudited.length,
      auditedPaths: uniqueAudited.slice(0, 15),
    };

    // Safe sensitive path probes (domain ownership verified)
    if (asset.verified_at) {
      const probes: Array<{
        path: string;
        code: string;
        title: string;
        severity: Severity;
        remediationSlug: string;
        match: (body: string) => boolean;
      }> = [
        {
          path: "/.env",
          code: "exposed-env",
          title: "Exposed .env environment file",
          severity: "critical",
          remediationSlug: "remove-exposed-files",
          match: (b) => /(DB_PASSWORD|APP_KEY|AWS_SECRET|DATABASE_URL|STRIPE_SECRET)\s*=/.test(b),
        },
        {
          path: "/.env.local",
          code: "exposed-env-local",
          title: "Exposed .env.local secrets file",
          severity: "critical",
          remediationSlug: "remove-exposed-files",
          match: (b) => /(DB_PASSWORD|APP_KEY|AWS_SECRET|DATABASE_URL|AUTH_SECRET)\s*=/.test(b),
        },
        {
          path: "/.env.production",
          code: "exposed-env-prod",
          title: "Exposed .env.production secrets file",
          severity: "critical",
          remediationSlug: "remove-exposed-files",
          match: (b) => /(DB_PASSWORD|APP_KEY|AWS_SECRET|DATABASE_URL|STRIPE_SECRET)\s*=/.test(b),
        },
        {
          path: "/.git/HEAD",
          code: "exposed-git",
          title: "Exposed .git repository metadata",
          severity: "critical",
          remediationSlug: "remove-exposed-files",
          match: (b) => /^ref:\s+refs\//m.test(b.trim()),
        },
        {
          path: "/phpinfo.php",
          code: "exposed-phpinfo",
          title: "Exposed phpinfo() debug page",
          severity: "critical",
          remediationSlug: "remove-exposed-files",
          match: (b) => b.includes("PHP Version") && b.includes("Configuration"),
        },
        {
          path: "/backup.sql",
          code: "exposed-backup-sql",
          title: "Exposed SQL database backup file",
          severity: "critical",
          remediationSlug: "remove-exposed-files",
          match: (b) => /(?:CREATE TABLE|INSERT INTO|PostgreSQL database dump|MySQL dump)/i.test(b),
        },
        {
          path: "/wp-config.php.bak",
          code: "exposed-wp-config-bak",
          title: "Exposed WordPress config backup file",
          severity: "critical",
          remediationSlug: "remove-exposed-files",
          match: (b) => /DB_NAME|DB_USER|DB_PASSWORD/.test(b),
        },
        {
          path: "/actuator/env",
          code: "exposed-actuator-env",
          title: "Exposed Spring Boot Actuator /env endpoint",
          severity: "critical",
          remediationSlug: "restrict-api-docs",
          match: (b) => b.includes("propertySources") || b.includes("activeProfiles"),
        },
        {
          path: "/swagger.json",
          code: "exposed-swagger-json",
          title: "Unauthenticated Swagger / OpenAPI specification exposed",
          severity: "medium",
          remediationSlug: "restrict-api-docs",
          match: (b) => /"(?:swagger|openapi)"\s*:/.test(b),
        },
        {
          path: "/openapi.json",
          code: "exposed-openapi-json",
          title: "Unauthenticated OpenAPI JSON schema exposed",
          severity: "medium",
          remediationSlug: "restrict-api-docs",
          match: (b) => /"openapi"\s*:/.test(b),
        },
      ];

      for (const probe of probes) {
        try {
          const probeRes = await safeFetch(`${origin}${probe.path}`, {
            method: "GET",
            followRedirects: false,
            timeoutMs: 3500,
            maxBytes: 32 * 1024,
          });
          if (probeRes.status === 200 && probe.match(probeRes.bodyText)) {
            findings.push({
              code: probe.code,
              title: probe.title,
              category: "Sensitive Exposure",
              severity: probe.severity,
              evidence: `${origin}${probe.path} returned HTTP 200 with sensitive content signature.`,
              remediationSlug: probe.remediationSlug,
            });
          }
        } catch {
          // Ignore unreachable probe safely
        }
      }
    }

    const completedAt = new Date().toISOString();
    const detectedCodes = new Set(findings.map((f) => f.code));

    const newScore = await withTransaction(async (tx) => {
      // Mark previously open findings that didn't reappear as resolved
      const existingOpen = await tx
        .prepare("SELECT id, code FROM findings WHERE asset_id = ? AND status = 'open'")
        .all<{ id: string; code: string }>(asset.id);

      for (const row of existingOpen) {
        if (!detectedCodes.has(row.code)) {
          await tx
            .prepare("UPDATE findings SET status = 'resolved', last_seen_at = ? WHERE id = ?")
            .run(completedAt, row.id);
        }
      }

      // Upsert current findings (preserving 'ignored' if user explicitly ignored it)
      for (const f of findings) {
        const existing = await tx
          .prepare("SELECT id, status FROM findings WHERE asset_id = ? AND code = ?")
          .get<{ id: string; status: string }>(asset.id, f.code);

        if (existing) {
          const nextStatus = existing.status === "ignored" ? "ignored" : "open";
          await tx
            .prepare(
              `UPDATE findings
               SET scan_run_id = ?, title = ?, category = ?, severity = ?, status = ?, evidence = ?, remediation_slug = ?, last_seen_at = ?
               WHERE id = ?`
            )
            .run(
              scanRunId,
              f.title,
              f.category,
              f.severity,
              nextStatus,
              truncateStr(f.evidence, 800),
              f.remediationSlug,
              completedAt,
              existing.id
            );
        } else {
          await tx
            .prepare(
              `INSERT INTO findings
               (id, asset_id, workspace_id, scan_run_id, code, title, category, severity, status, evidence, remediation_slug, first_seen_at, last_seen_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, ?)`
            )
            .run(
              newId("fnd"),
              asset.id,
              workspaceId,
              scanRunId,
              f.code,
              f.title,
              f.category,
              f.severity,
              truncateStr(f.evidence, 800),
              f.remediationSlug,
              completedAt,
              completedAt
            );
        }
      }

      const score = await recalculateAssetScore(asset.id, tx);
      await tx
        .prepare(
          "UPDATE assets SET last_scan_at = ?, security_score = ?, last_latency_ms = ?, ssl_days_remaining = ?, pages_crawled_count = ? WHERE id = ?"
        )
        .run(
          completedAt,
          score,
          passive.responseMs,
          passive.sslDaysRemaining,
          uniqueAudited.length,
          asset.id
        );

      await tx
        .prepare(
          `UPDATE scan_runs
           SET status = 'completed', score = ?, summary_json = ?, completed_at = ?
           WHERE id = ?`
        )
        .run(score, safeJsonStringify(checksSummary), completedAt, scanRunId);

      // Emit critical outbox alert if critical findings exist
      const criticals = findings.filter((f) => f.severity === "critical");
      if (criticals.length > 0) {
        await tx
          .prepare(
            `INSERT INTO alert_outbox
             (id, workspace_id, asset_id, incident_id, channel, severity, title, body, delivery_status, target, created_at)
             VALUES (?, ?, ?, NULL, 'in_app', 'critical', ?, ?, 'delivered', 'dashboard', ?)`
          )
          .run(
            newId("alt"),
            workspaceId,
            asset.id,
            `[${asset.name}] ${criticals.length} critical posture issue(s) found`,
            criticals.map((c) => `• ${c.title}: ${c.evidence}`).join("\n"),
            completedAt
          );
      }

      return score;
    });

    publishWorkspaceEvent({
      type: "scan",
      workspaceId,
      assetId: asset.id,
      timestamp: completedAt,
      payload: {
        scanRunId,
        assetName: asset.name,
        score: newScore,
        findingsCount: findings.length,
      },
    });

    return {
      scanRunId,
      score: newScore,
      findingsCount: findings.length,
      checksSummary,
    };
  } catch (err) {
    const failedAt = new Date().toISOString();
    const msg = truncateStr(err instanceof Error ? err.message : "Scan failed unexpectedly", 500);
    await db
      .prepare(
        "UPDATE scan_runs SET status = 'failed', error_message = ?, completed_at = ? WHERE id = ?"
      )
      .run(msg, failedAt, scanRunId);

    publishWorkspaceEvent({
      type: "scan",
      workspaceId,
      assetId: asset.id,
      timestamp: failedAt,
      payload: { scanRunId, assetName: asset.name, error: msg, status: "failed" },
    });

    throw err;
  }
}
