import crypto from "node:crypto";
import { z } from "zod";
import { getDb, withTransaction } from "./db";
import { publishWorkspaceEvent } from "./event-bus";
import { recordSlidingWindowHit } from "./rate-limit";
import { recalculateAssetScore } from "./scanner";
import { newId, safeJsonStringify, truncateStr } from "./security";
import { safeFetch } from "./ssrf";

export const IngestEventSchema = z.object({
  eventType: z
    .enum([
      "sdk.connected",
      "auth.login_failed",
      "auth.login_success",
      "http.request",
      "http.suspicious_request",
      "admin.action",
      "error.spike",
      "security.price_tampering",
      "security.idor_attempt",
      "security.mass_assignment",
      "security.privilege_escalation",
    ])
    .default("http.request"),
  severity: z.enum(["critical", "high", "medium", "low", "info"]).optional(),
  sourceIp: z.string().trim().max(64).optional(),
  userAgent: z.string().trim().max(300).optional(),
  path: z.string().trim().max(500).optional(),
  method: z.string().trim().max(16).optional(),
  statusCode: z.number().int().min(100).max(599).optional(),
  actor: z.string().trim().max(120).optional(),
  metadata: z.record(z.unknown()).optional(),
});

export type IngestEventInput = z.infer<typeof IngestEventSchema>;

interface RuleTrigger {
  ruleCode: string;
  title: string;
  severity: "critical" | "high" | "medium" | "low";
  summary: string;
  remediationSlug: string;
}

const SEVERITY_RANK: Record<string, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

const SQLI_PATTERN =
  /(\bunion\b\s+\bselect\b|'\s*or\s*'?\d+'?\s*=\s*'?\d+|\bor\s+1\s*=\s*1\b|;\s*drop\s+table|\bwaitfor\s+delay\b|\bsleep\(\s*\d+\s*\)|xp_cmdshell)/i;
const XSS_PATTERN = /(<\s*script\b|javascript:|on(?:error|load|click|mouseover)\s*=)/i;
const TRAVERSAL_PATTERN = /(\.\.\/|\.\.\\|%2e%2e%2f|%2e%2e\/|\/etc\/passwd|c:\\windows\\win\.ini)/i;
const OBJECT_ROUTE_RE = /\/(?:api\/)?(?:users?|accounts?|orders?|invoices?|payments?|profiles?|customers?)\/([a-zA-Z0-9_-]{1,64})(?:\/|$)/i;

function hasNumericPriceTampering(meta: Record<string, unknown> | undefined): string | null {
  if (!meta) return null;
  const clientAmount = typeof meta.clientAmount === "number" ? meta.clientAmount : undefined;
  const serverAmount = typeof meta.serverAmount === "number" ? meta.serverAmount : undefined;
  if (
    typeof clientAmount === "number" &&
    typeof serverAmount === "number" &&
    Math.abs(clientAmount - serverAmount) > 0.001
  ) {
    return `client submitted ${clientAmount} vs server expected ${serverAmount}`;
  }
  for (const key of ["price", "amount", "total", "quantity"]) {
    const val = meta[key];
    if (typeof val === "number" && val <= 0) {
      return `invalid non-positive ${key}=${val}`;
    }
  }
  return null;
}

function evaluateEventRules(
  assetId: string,
  event: IngestEventInput,
  bruteForceThreshold = 5
): { computedSeverity: "critical" | "high" | "medium" | "low" | "info"; triggers: RuleTrigger[] } {
  const triggers: RuleTrigger[] = [];
  const ip = event.sourceIp || "unknown";
  const path = event.path || "/";
  const inspectSurface = `${path} ${safeJsonStringify(event.metadata ?? {}, 2048)}`;

  if (event.eventType === "sdk.connected") {
    return { computedSeverity: "info", triggers: [] };
  }

  // 1. Price / Quantity / Checkout Tampering detection
  const priceAnomaly = hasNumericPriceTampering(event.metadata);
  if (event.eventType === "security.price_tampering" || priceAnomaly) {
    triggers.push({
      ruleCode: "rule-price-tampering",
      title: `Browser price or total tampering blocked on ${truncateStr(path, 55)}`,
      severity: "critical",
      summary: `Client-modified checkout price/quantity detected from ${ip}${event.actor ? ` (actor: ${event.actor})` : ""}${priceAnomaly ? `: ${priceAnomaly}` : ""}.`,
      remediationSlug: "prevent-price-tampering",
    });
  }

  // 2. Broken Object-Level Authorization (IDOR / accessing another user's account)
  if (event.eventType === "security.idor_attempt") {
    triggers.push({
      ruleCode: "rule-idor-probe",
      title: `Cross-account IDOR access attempt on ${truncateStr(path, 55)}`,
      severity: "critical",
      summary: `Unauthorized access attempt to another user's record from ${ip}${event.actor ? ` (actor: ${event.actor})` : ""} on ${event.method ?? "GET"} ${truncateStr(path, 100)}.`,
      remediationSlug: "prevent-idor-access",
    });
  } else if (
    (event.statusCode === 403 || event.statusCode === 404) &&
    OBJECT_ROUTE_RE.test(path)
  ) {
    const idorHits = recordSlidingWindowHit(
      `rule:idor:${assetId}:${event.actor ? event.actor.toLowerCase() : ip}`,
      5 * 60 * 1000
    );
    if (idorHits >= 4) {
      triggers.push({
        ruleCode: "rule-idor-probe",
        title: `Sequential account / object ID enumeration from ${ip}`,
        severity: "high",
        summary: `Detected ${idorHits} denied/missing object lookups on sensitive account/order routes in 5 minutes from ${ip}${event.actor ? ` (actor: ${event.actor})` : ""}.`,
        remediationSlug: "prevent-idor-access",
      });
    }
  }

  // 3. Privilege Escalation / Mass Assignment detection
  if (
    event.eventType === "security.mass_assignment" ||
    event.eventType === "security.privilege_escalation"
  ) {
    triggers.push({
      ruleCode: "rule-privilege-escalation",
      title: `Privilege or role tampering attempt on ${truncateStr(path, 55)}`,
      severity: "high",
      summary: `Client attempted to inject restricted authorization fields or invoke privileged routes from ${ip}${event.actor ? ` (actor: ${event.actor})` : ""}.`,
      remediationSlug: "prevent-idor-access",
    });
  }

  // 4. Brute-force / credential stuffing detection
  if (event.eventType === "auth.login_failed") {
    const ipHits = recordSlidingWindowHit(`rule:bf:ip:${assetId}:${ip}`, 5 * 60 * 1000);
    const actorHits = event.actor
      ? recordSlidingWindowHit(
          `rule:bf:actor:${assetId}:${event.actor.toLowerCase()}`,
          5 * 60 * 1000
        )
      : 0;

    const threshold = Math.max(3, Math.min(50, bruteForceThreshold));
    if (ipHits >= threshold || actorHits >= threshold + 2) {
      const count = Math.max(ipHits, actorHits);
      const severity = count >= threshold * 2 ? "critical" : "high";
      triggers.push({
        ruleCode: "rule-brute-force",
        title: `Brute-force login burst from ${ip}`,
        severity,
        summary: `Detected ${count} failed login attempts in 5 minutes (IP: ${ip}${event.actor ? `, target: ${event.actor}` : ""}).`,
        remediationSlug: "mitigate-brute-force",
      });
    }
  }

  // 2. Injection & traversal probe detection
  if (SQLI_PATTERN.test(inspectSurface)) {
    triggers.push({
      ruleCode: "rule-sqli-probe",
      title: `SQL injection probe on ${truncateStr(path, 60)}`,
      severity: "high",
      summary: `Suspicious SQL injection signature detected from ${ip} on ${event.method ?? "GET"} ${truncateStr(path, 120)}.`,
      remediationSlug: "mitigate-injection",
    });
  }

  if (XSS_PATTERN.test(inspectSurface)) {
    triggers.push({
      ruleCode: "rule-xss-probe",
      title: `XSS payload probe on ${truncateStr(path, 60)}`,
      severity: "high",
      summary: `Cross-site scripting payload signature detected from ${ip} on ${truncateStr(path, 120)}.`,
      remediationSlug: "mitigate-injection",
    });
  }

  if (TRAVERSAL_PATTERN.test(inspectSurface)) {
    triggers.push({
      ruleCode: "rule-path-traversal",
      title: `Path traversal probe on ${truncateStr(path, 60)}`,
      severity: "high",
      summary: `Directory traversal attempt detected from ${ip} targeting ${truncateStr(path, 120)}.`,
      remediationSlug: "mitigate-injection",
    });
  }

  // 3. Error / scanner spike detection
  if (
    event.eventType === "error.spike" ||
    (typeof event.statusCode === "number" &&
      (event.statusCode >= 500 || event.statusCode === 401 || event.statusCode === 403 || event.statusCode === 404))
  ) {
    const errHits = recordSlidingWindowHit(`rule:err:${assetId}:${ip}`, 60 * 1000);
    if (errHits >= 13 || event.eventType === "error.spike") {
      triggers.push({
        ruleCode: "rule-error-spike",
        title: `Abnormal HTTP error / scanner spike from ${ip}`,
        severity: event.statusCode && event.statusCode >= 500 ? "high" : "medium",
        summary: `Burst of error/blocked responses (${event.statusCode ?? "5xx"}) from ${ip} around ${truncateStr(path, 80)}.`,
        remediationSlug: "mitigate-error-spike",
      });
    }
  }

  // 4. Sensitive admin action audit
  if (event.eventType === "admin.action") {
    triggers.push({
      ruleCode: "rule-admin-action",
      title: `Privileged admin action on ${truncateStr(path, 60)}`,
      severity: "medium",
      summary: `Admin action logged by ${event.actor || "unknown actor"} from ${ip} (${truncateStr(path, 100)}).`,
      remediationSlug: "review-admin-action",
    });
  }

  let computedSeverity: "critical" | "high" | "medium" | "low" | "info" =
    event.severity ?? (event.eventType === "auth.login_failed" ? "low" : "info");

  for (const t of triggers) {
    if ((SEVERITY_RANK[t.severity] ?? 0) > (SEVERITY_RANK[computedSeverity] ?? 0)) {
      computedSeverity = t.severity;
    }
  }

  return { computedSeverity, triggers };
}

export function signWebhookPayload(secret: string, timestampSec: number, payloadBody: string): string {
  const mac = crypto
    .createHmac("sha256", secret)
    .update(`${timestampSec}.${payloadBody}`, "utf8")
    .digest("hex");
  return `t=${timestampSec},v1=${mac}`;
}

export function buildWebhookDeliveryPayload(params: {
  webhookUrl: string;
  incidentId: string | null;
  assetId: string;
  severity: string;
  title: string;
  body: string;
  timestamp: string;
}): string {
  const lowerUrl = params.webhookUrl.toLowerCase();
  const isDiscord =
    lowerUrl.includes("discord.com/api/webhooks/") ||
    lowerUrl.includes("discordapp.com/api/webhooks/");
  const isSlack = lowerUrl.includes("hooks.slack.com/services/");

  if (isDiscord) {
    const colorMap: Record<string, number> = {
      critical: 0xf43f5e,
      high: 0xf97316,
      medium: 0xf59e0b,
      low: 0x38bdf8,
      info: 0x64748b,
    };
    return safeJsonStringify(
      {
        username: "TraceWard Security",
        embeds: [
          {
            title: params.title,
            description: params.body,
            color: colorMap[params.severity] ?? 0x3b82f6,
            fields: [
              { name: "Severity", value: params.severity.toUpperCase(), inline: true },
              { name: "Asset ID", value: params.assetId, inline: true },
            ],
            timestamp: params.timestamp,
          },
        ],
      },
      4096
    );
  }

  if (isSlack) {
    return safeJsonStringify(
      {
        text: `[${params.severity.toUpperCase()}] ${params.title}\n${params.body}`,
      },
      4096
    );
  }

  return safeJsonStringify(
    {
      source: "TraceWard",
      incidentId: params.incidentId,
      assetId: params.assetId,
      severity: params.severity,
      title: params.title,
      summary: params.body,
      timestamp: params.timestamp,
    },
    4096
  );
}

export async function dispatchOptionalWebhook(params: {
  workspaceId: string;
  assetId: string;
  incidentId: string | null;
  webhookUrl: string;
  webhookSecret?: string | null;
  severity: string;
  title: string;
  body: string;
  existingOutboxId?: string;
}): Promise<{ ok: boolean; error?: string }> {
  const db = await getDb();
  const createdAt = new Date().toISOString();
  const timestampSec = Math.floor(Date.now() / 1000);
  const payloadBody = buildWebhookDeliveryPayload({
    webhookUrl: params.webhookUrl,
    incidentId: params.incidentId,
    assetId: params.assetId,
    severity: params.severity,
    title: params.title,
    body: params.body,
    timestamp: createdAt,
  });
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (params.webhookSecret) {
    headers["x-traceward-signature"] = signWebhookPayload(
      params.webhookSecret,
      timestampSec,
      payloadBody
    );
  }

  try {
    const res = await safeFetch(params.webhookUrl, {
      method: "POST",
      headers,
      body: payloadBody,
      timeoutMs: 4000,
      followRedirects: false,
    });
    const ok = res.status >= 200 && res.status < 300;
    const errMsg = ok ? null : `HTTP ${res.status}`;

    if (params.existingOutboxId) {
      await db
        .prepare(
          "UPDATE alert_outbox SET delivery_status = ?, error_message = ?, created_at = ? WHERE id = ?"
        )
        .run(ok ? "delivered" : "failed", errMsg, createdAt, params.existingOutboxId);
    } else {
      await db
        .prepare(
          `INSERT INTO alert_outbox
           (id, workspace_id, asset_id, incident_id, channel, severity, title, body, delivery_status, target, error_message, created_at)
           VALUES (?, ?, ?, ?, 'webhook', ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          newId("alt"),
          params.workspaceId,
          params.assetId,
          params.incidentId,
          params.severity,
          params.title,
          params.body,
          ok ? "delivered" : "failed",
          truncateStr(params.webhookUrl, 200),
          errMsg,
          createdAt
        );
    }
    return ok ? { ok: true } : { ok: false, error: errMsg ?? undefined };
  } catch (err) {
    const errMsg = truncateStr(err instanceof Error ? err.message : "Webhook delivery failed", 250);
    if (params.existingOutboxId) {
      await db
        .prepare(
          "UPDATE alert_outbox SET delivery_status = 'failed', error_message = ?, created_at = ? WHERE id = ?"
        )
        .run(errMsg, createdAt, params.existingOutboxId);
    } else {
      await db
        .prepare(
          `INSERT INTO alert_outbox
           (id, workspace_id, asset_id, incident_id, channel, severity, title, body, delivery_status, target, error_message, created_at)
           VALUES (?, ?, ?, ?, 'webhook', ?, ?, ?, 'failed', ?, ?, ?)`
        )
        .run(
          newId("alt"),
          params.workspaceId,
          params.assetId,
          params.incidentId,
          params.severity,
          params.title,
          params.body,
          truncateStr(params.webhookUrl, 200),
          errMsg,
          createdAt
        );
    }
    return { ok: false, error: errMsg };
  }
}

export async function processIngestedEvents(params: {
  assetId: string;
  workspaceId: string;
  assetName: string;
  webhookUrl: string | null;
  webhookSecret?: string | null;
  bruteForceThreshold?: number;
  events: IngestEventInput[];
}): Promise<{
  accepted: number;
  incidentsCreatedOrUpdated: number;
  securityScore: number;
}> {
  const nowIso = new Date().toISOString();
  const pendingWebhooks: Array<{
    incidentId: string;
    severity: string;
    title: string;
    body: string;
  }> = [];

  let incidentsTouched = 0;

  const { createdEvents, touchedIncidents } = await withTransaction(async (tx) => {
    const evts: Array<Record<string, unknown>> = [];
    const incs: Array<Record<string, unknown>> = [];

    for (const ev of params.events) {
      const { computedSeverity, triggers } = evaluateEventRules(
        params.assetId,
        ev,
        params.bruteForceThreshold ?? 5
      );
      const eventId = newId("evt");

      await tx
        .prepare(
          `INSERT INTO security_events
           (id, asset_id, workspace_id, event_type, severity, source_ip, user_agent, path, method, status_code, actor, payload_json, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          eventId,
          params.assetId,
          params.workspaceId,
          ev.eventType,
          computedSeverity,
          ev.sourceIp ?? null,
          ev.userAgent ? truncateStr(ev.userAgent, 300) : null,
          ev.path ? truncateStr(ev.path, 500) : null,
          ev.method ? truncateStr(ev.method.toUpperCase(), 16) : null,
          ev.statusCode ?? null,
          ev.actor ? truncateStr(ev.actor, 120) : null,
          safeJsonStringify(ev.metadata ?? {}, 4096),
          nowIso
        );

      evts.push({
        id: eventId,
        assetId: params.assetId,
        assetName: params.assetName,
        eventType: ev.eventType,
        severity: computedSeverity,
        sourceIp: ev.sourceIp ?? null,
        path: ev.path ?? null,
        method: ev.method ?? null,
        statusCode: ev.statusCode ?? null,
        actor: ev.actor ?? null,
        createdAt: nowIso,
      });

      for (const trigger of triggers) {
        incidentsTouched++;
        const sourceIpKey = ev.sourceIp ?? "unknown";
        const existing = await tx
          .prepare(
            `SELECT id, severity, occurrence_count, last_seen_at
             FROM incidents
             WHERE asset_id = ? AND rule_code = ? AND COALESCE(source_ip, 'unknown') = ?
               AND status IN ('open', 'investigating')
             ORDER BY last_seen_at DESC
             LIMIT 1`
          )
          .get<{ id: string; severity: string; occurrence_count: number; last_seen_at: string }>(
            params.assetId,
            trigger.ruleCode,
            sourceIpKey
          );

        if (existing) {
          const nextSeverity =
            (SEVERITY_RANK[trigger.severity] ?? 0) > (SEVERITY_RANK[existing.severity] ?? 0)
              ? trigger.severity
              : existing.severity;
          const nextCount = existing.occurrence_count + 1;

          await tx
            .prepare(
              `UPDATE incidents
               SET severity = ?, title = ?, summary = ?, occurrence_count = ?, last_seen_at = ?
               WHERE id = ?`
            )
            .run(nextSeverity, trigger.title, trigger.summary, nextCount, nowIso, existing.id);

          // Keep corresponding alert outbox entries synchronized with latest hit summary
          await tx
            .prepare(
              `UPDATE alert_outbox
               SET severity = ?, body = ?
               WHERE incident_id = ? AND channel = 'in_app'`
            )
            .run(nextSeverity, trigger.summary, existing.id);
          await tx
            .prepare(
              `UPDATE alert_outbox
               SET severity = ?, body = ?
               WHERE incident_id = ? AND channel = 'email_preview'`
            )
            .run(
              nextSeverity,
              `${trigger.summary}\n\nRecommended Action: Open Fix Guide (${trigger.remediationSlug}) in TraceWard.`,
              existing.id
            );

          incs.push({
            id: existing.id,
            assetId: params.assetId,
            assetName: params.assetName,
            ruleCode: trigger.ruleCode,
            title: trigger.title,
            severity: nextSeverity,
            status: "open",
            occurrenceCount: nextCount,
            lastSeenAt: nowIso,
            isNew: false,
          });
        } else {
          const incidentId = newId("inc");
          await tx
            .prepare(
              `INSERT INTO incidents
               (id, asset_id, workspace_id, rule_code, title, severity, status, source_ip, summary, remediation_slug, occurrence_count, first_seen_at, last_seen_at)
               VALUES (?, ?, ?, ?, ?, ?, 'open', ?, ?, ?, 1, ?, ?)`
            )
            .run(
              incidentId,
              params.assetId,
              params.workspaceId,
              trigger.ruleCode,
              trigger.title,
              trigger.severity,
              ev.sourceIp ?? null,
              truncateStr(trigger.summary, 600),
              trigger.remediationSlug,
              nowIso,
              nowIso
            );

          // Deliver in-app & email preview alert entries
          const alertTitle = `[${params.assetName}] ${trigger.title}`;
          await tx
            .prepare(
              `INSERT INTO alert_outbox
               (id, workspace_id, asset_id, incident_id, channel, severity, title, body, delivery_status, target, created_at)
               VALUES (?, ?, ?, ?, 'in_app', ?, ?, ?, 'delivered', 'dashboard', ?)`
            )
            .run(
              newId("alt"),
              params.workspaceId,
              params.assetId,
              incidentId,
              trigger.severity,
              alertTitle,
              trigger.summary,
              nowIso
            );

          await tx
            .prepare(
              `INSERT INTO alert_outbox
               (id, workspace_id, asset_id, incident_id, channel, severity, title, body, delivery_status, target, created_at)
               VALUES (?, ?, ?, ?, 'email_preview', ?, ?, ?, 'delivered', 'workspace-owner@local', ?)`
            )
            .run(
              newId("alt"),
              params.workspaceId,
              params.assetId,
              incidentId,
              trigger.severity,
              alertTitle,
              `${trigger.summary}\n\nRecommended Action: Open Fix Guide (${trigger.remediationSlug}) in TraceWard.`,
              nowIso
            );

          if (params.webhookUrl) {
            pendingWebhooks.push({
              incidentId,
              severity: trigger.severity,
              title: alertTitle,
              body: trigger.summary,
            });
          }

          incs.push({
            id: incidentId,
            assetId: params.assetId,
            assetName: params.assetName,
            ruleCode: trigger.ruleCode,
            title: trigger.title,
            severity: trigger.severity,
            status: "open",
            occurrenceCount: 1,
            lastSeenAt: nowIso,
            isNew: true,
          });
        }
      }
    }

    return { createdEvents: evts, touchedIncidents: incs };
  });

  const securityScore = await recalculateAssetScore(params.assetId);

  // Publish live updates to connected dashboard SSE clients
  for (const evt of createdEvents) {
    publishWorkspaceEvent({
      type: "event",
      workspaceId: params.workspaceId,
      assetId: params.assetId,
      timestamp: nowIso,
      payload: evt,
    });
  }
  for (const inc of touchedIncidents) {
    publishWorkspaceEvent({
      type: "incident",
      workspaceId: params.workspaceId,
      assetId: params.assetId,
      timestamp: nowIso,
      payload: { ...inc, securityScore },
    });
  }

  // Fire optional webhooks asynchronously without blocking ingestion response
  if (params.webhookUrl && pendingWebhooks.length > 0) {
    for (const wh of pendingWebhooks) {
      void dispatchOptionalWebhook({
        workspaceId: params.workspaceId,
        assetId: params.assetId,
        webhookUrl: params.webhookUrl,
        webhookSecret: params.webhookSecret,
        ...wh,
      });
    }
  }

  return {
    accepted: params.events.length,
    incidentsCreatedOrUpdated: incidentsTouched,
    securityScore,
  };
}
