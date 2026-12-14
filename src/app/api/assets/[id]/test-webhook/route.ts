import { NextResponse } from "next/server";
import { requireAuthUser } from "@/lib/auth";
import { getDb } from "@/lib/db";
import { dispatchOptionalWebhook } from "@/lib/detection";
import { checkSlidingWindow } from "@/lib/rate-limit";
import { assertSameOrigin, errorResponse, HttpError } from "@/lib/security";

export async function POST(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  try {
    assertSameOrigin(request);
    const user = await requireAuthUser();
    if (user.role === "viewer") {
      throw new HttpError(403, "Viewers cannot send test webhooks.", "FORBIDDEN");
    }

    const limit = checkSlidingWindow(`testwh:${user.workspaceId}`, 10, 5 * 60 * 1000);
    if (!limit.allowed) {
      throw new HttpError(429, "Too many test webhook requests. Please wait a minute.");
    }

    const { id } = await context.params;
    const db = await getDb();
    const asset = await db
      .prepare(
        "SELECT id, workspace_id, name, webhook_url, webhook_secret FROM assets WHERE id = ? AND workspace_id = ? LIMIT 1"
      )
      .get<{
        id: string;
        workspace_id: string;
        name: string;
        webhook_url: string | null;
        webhook_secret: string | null;
      }>(id, user.workspaceId);

    if (!asset) {
      throw new HttpError(404, "Asset not found.", "NOT_FOUND");
    }
    if (!asset.webhook_url) {
      throw new HttpError(400, "Save an Alert Webhook URL first before testing delivery.");
    }

    const res = await dispatchOptionalWebhook({
      workspaceId: asset.workspace_id,
      assetId: asset.id,
      incidentId: null,
      webhookUrl: asset.webhook_url,
      webhookSecret: asset.webhook_secret,
      severity: "info",
      title: `[${asset.name}] TraceWard Webhook Test`,
      body: "Test alert confirmed: Slack, Discord, and X-TraceWard-Signature deliveries are connected.",
    });

    if (!res.ok) {
      return NextResponse.json(
        { ok: false, error: res.error || "Webhook receiver rejected the request." },
        { status: 502 }
      );
    }

    return NextResponse.json({ ok: true });
  } catch (error) {
    return errorResponse(error, "Failed to send test webhook.");
  }
}
