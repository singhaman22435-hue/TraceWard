import { NextResponse } from "next/server";
import { z } from "zod";
import { requireAuthUser } from "@/lib/auth";
import { getDb } from "@/lib/db";
import { dispatchOptionalWebhook } from "@/lib/detection";
import { assertSameOrigin, errorResponse, HttpError } from "@/lib/security";

const RetryWebhookSchema = z.object({
  alertId: z.string().trim().min(1),
});

export async function GET() {
  try {
    const user = await requireAuthUser();
    const db = await getDb();
    const alerts = await db
      .prepare(
        `SELECT o.*, a.name AS asset_name
         FROM alert_outbox o
         JOIN assets a ON a.id = o.asset_id
         WHERE o.workspace_id = ?
         ORDER BY o.created_at DESC
         LIMIT 100`
      )
      .all(user.workspaceId);

    return NextResponse.json({ alerts });
  } catch (error) {
    return errorResponse(error, "Failed to load alert outbox.");
  }
}

export async function POST(request: Request) {
  try {
    assertSameOrigin(request);
    const user = await requireAuthUser();
    if (user.role === "viewer") {
      throw new HttpError(403, "Viewers cannot retry webhooks.", "FORBIDDEN");
    }

    const body = await request.json().catch(() => null);
    const parsed = RetryWebhookSchema.safeParse(body);
    if (!parsed.success) {
      throw new HttpError(400, "alertId is required.");
    }

    const db = await getDb();
    const alert = await db
      .prepare(
        `SELECT o.id, o.workspace_id, o.asset_id, o.incident_id, o.channel, o.severity, o.title, o.body,
                a.webhook_url, a.webhook_secret
         FROM alert_outbox o
         JOIN assets a ON a.id = o.asset_id
         WHERE o.id = ? AND o.workspace_id = ?
         LIMIT 1`
      )
      .get<{
        id: string;
        workspace_id: string;
        asset_id: string;
        incident_id: string | null;
        channel: string;
        severity: string;
        title: string;
        body: string;
        webhook_url: string | null;
        webhook_secret: string | null;
      }>(parsed.data.alertId, user.workspaceId);

    if (!alert) {
      throw new HttpError(404, "Alert entry not found.", "NOT_FOUND");
    }
    if (alert.channel !== "webhook" || !alert.webhook_url) {
      throw new HttpError(400, "Only webhook alerts with a configured webhook URL can be retried.");
    }

    const result = await dispatchOptionalWebhook({
      workspaceId: alert.workspace_id,
      assetId: alert.asset_id,
      incidentId: alert.incident_id,
      webhookUrl: alert.webhook_url,
      webhookSecret: alert.webhook_secret,
      severity: alert.severity,
      title: alert.title,
      body: alert.body,
      existingOutboxId: alert.id,
    });

    return NextResponse.json({ ok: result.ok, error: result.error });
  } catch (error) {
    return errorResponse(error, "Failed to retry webhook delivery.");
  }
}
