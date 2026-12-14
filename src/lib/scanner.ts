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

  const scanRunId = newId("scan");
  const startedAt = new Date().toISOString();

  await db
    .prepare(
      "INSERT INTO scan_runs (id, asset_id, workspace_id, status, started_at) VALUES (?, ?, ?, 'running', ?)"
    )
    .run(scanRunId, asset.id, workspaceId, startedAt);

  const findings: RawFinding[] = [];
  const checksSummary: Record<string, unknown> = {
    verifiedDomain: Boolean(asset.verified_at),
  };

  try {
    const validated = await assertSafePublicUrl(asset.base_url);
    const targetUrl = validated.url;
    const hostname = targetUrl.hostname;
    checksSummary.resolvedIps = validated.resolvedIps;

    // 1. Fetch primary URL safely
    const mainRes = await safeFetch(targetUrl.toString(), { method: "GET" });
    checksSummary.httpStatus = mainRes.status;
    checksSummary.finalUrl = mainRes.finalUrl;

    const finalParsed = new URL(mainRes.finalUrl);
    if (finalParsed.protocol !== "https:") {
      findings.push({
        code: "no-https",
        title: "Website does not enforce HTTPS",
        category: "Transport Security",
        severity: "critical",
        evidence: `Final URL resolved to ${mainRes.finalUrl} without HTTPS.`,
        remediationSlug: "enable-https-hsts",
      });
    }

    // 2. TLS inspection on port 443 using pinned IP to prevent DNS rebinding
    const tlsPort = finalParsed.port ? Number(finalParsed.port) : 443;
    const tlsRes = await inspectTls(
      hostname,
      finalParsed.protocol === "https:" ? tlsPort : 443,
      validated.resolvedIps[0]
    );
    checksSummary.tls = tlsRes;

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

    // 3. Security headers check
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

    // 4. CORS Reflection Check
    try {
      const corsRes = await safeFetch(mainRes.finalUrl, {
        method: "GET",
        headers: { Origin: "https://evil-check.example" },
        followRedirects: false,
        timeoutMs: 5000,
      });
      const acao = corsRes.headers.get("access-control-allow-origin");
      const acac = corsRes.headers.get("access-control-allow-credentials");
      if (acao === "https://evil-check.example" && acac?.toLowerCase() === "true") {
        findings.push({
          code: "permissive-cors-credentials",
          title: "Dangerous CORS origin reflection with credentials enabled",
          category: "Access Control",
          severity: "high",
          evidence: `Origin 'https://evil-check.example' was reflected in Access-Control-Allow-Origin alongside Access-Control-Allow-Credentials: true.`,
          remediationSlug: "fix-cors",
        });
      }
    } catch {
      // Non-fatal check
    }

    // 5. DNS Security Checks (SPF, DMARC, CAA)
    const rootDomain = getRootDomain(hostname);
    const txtRoot = await withTimeout(dns.resolveTxt(rootDomain), 4000, [] as string[][]);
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

    const dmarcRecords = await withTimeout(
      dns.resolveTxt(`_dmarc.${rootDomain}`),
      4000,
      [] as string[][]
    );
    const hasDmarc = dmarcRecords.some((parts) =>
      parts.join("").toLowerCase().includes("v=dmarc1")
    );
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

    const caaRecords = await withTimeout(dns.resolveCaa(rootDomain), 4000, []);
    checksSummary.dns = { hasSpf, hasDmarc, hasCaa: caaRecords.length > 0 };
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

    // 6. Safe sensitive path probes (only when domain ownership is verified)
    if (asset.verified_at) {
      const origin = finalParsed.origin;
      const probes: Array<{
        path: string;
        code: string;
        title: string;
        match: (body: string) => boolean;
      }> = [
        {
          path: "/.env",
          code: "exposed-env",
          title: "Exposed .env environment file",
          match: (b) => /(DB_PASSWORD|APP_KEY|AWS_SECRET|DATABASE_URL|STRIPE_SECRET)\s*=/.test(b),
        },
        {
          path: "/.git/HEAD",
          code: "exposed-git",
          title: "Exposed .git repository metadata",
          match: (b) => /^ref:\s+refs\//m.test(b.trim()),
        },
        {
          path: "/phpinfo.php",
          code: "exposed-phpinfo",
          title: "Exposed phpinfo() debug page",
          match: (b) => b.includes("PHP Version") && b.includes("Configuration"),
        },
      ];

      for (const probe of probes) {
        try {
          const probeRes = await safeFetch(`${origin}${probe.path}`, {
            method: "GET",
            followRedirects: false,
            timeoutMs: 4000,
            maxBytes: 32 * 1024,
          });
          if (probeRes.status === 200 && probe.match(probeRes.bodyText)) {
            findings.push({
              code: probe.code,
              title: probe.title,
              category: "Sensitive Exposure",
              severity: "critical",
              evidence: `${origin}${probe.path} returned HTTP 200 with sensitive content signature.`,
              remediationSlug: "remove-exposed-files",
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
        .prepare("UPDATE assets SET last_scan_at = ?, security_score = ? WHERE id = ?")
        .run(completedAt, score, asset.id);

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
