import crypto from "node:crypto";
import { NextResponse } from "next/server";
import { z } from "zod";
import { requireAuthUser } from "@/lib/auth";
import { getDb } from "@/lib/db";
import { getFixGuide } from "@/lib/fix-guides";
import { errorResponse, HttpError } from "@/lib/security";
import { assertSafePublicUrl } from "@/lib/ssrf";

const UpdateAssetSchema = z.object({
  name: z.string().trim().min(2).max(80).optional(),
  stackType: z
    .enum(["Next.js", "Express", "Nginx", "WordPress", "Cloudflare", "Generic"])
    .optional(),
  webhookUrl: z.string().trim().max(300).nullable().optional(),
  scanIntervalHours: z.union([z.literal(0), z.literal(1), z.literal(6), z.literal(24)]).optional(),
  bruteForceThreshold: z.number().int().min(3).max(50).optional(),
  badgeEnabled: z.boolean().optional(),
  shareReport: z.boolean().optional(),
});

export async function GET(
  _request: Request,
  context: { params: Promise<{ id: string }> }
) {
  try {
    const user = await requireAuthUser();
    const { id } = await context.params;
    const db = await getDb();

    const asset = await db
      .prepare("SELECT * FROM assets WHERE id = ? AND workspace_id = ?")
      .get<{
        id: string;
        workspace_id: string;
        name: string;
        asset_type: string;
        base_url: string;
        hostname: string;
        stack_type: string;
        verify_token: string;
        verified_at: string | null;
        security_score: number;
        last_scan_at: string | null;
        webhook_url: string | null;
        created_at: string;
      }>(id, user.workspaceId);

    if (!asset) {
      throw new HttpError(404, "Asset not found.", "NOT_FOUND");
    }

    const [apiKeys, scanRuns, rawFindings, rawIncidents, events] = await Promise.all([
      db
        .prepare(
          `SELECT id, name, key_prefix, last_used_at, revoked_at, created_at
           FROM api_keys WHERE asset_id = ? AND workspace_id = ? ORDER BY created_at DESC`
        )
        .all(asset.id, user.workspaceId),
      db
        .prepare(
          `SELECT id, status, score, summary_json, started_at, completed_at, error_message
           FROM scan_runs WHERE asset_id = ? AND workspace_id = ? ORDER BY started_at DESC LIMIT 10`
        )
        .all(asset.id, user.workspaceId),
      db
        .prepare(
          `SELECT * FROM findings WHERE asset_id = ? AND workspace_id = ?
           ORDER BY CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END, last_seen_at DESC`
        )
        .all<Record<string, unknown> & { remediation_slug: string }>(asset.id, user.workspaceId),
      db
        .prepare(
          `SELECT * FROM incidents WHERE asset_id = ? AND workspace_id = ?
           ORDER BY last_seen_at DESC LIMIT 50`
        )
        .all<Record<string, unknown> & { remediation_slug: string }>(asset.id, user.workspaceId),
      db
        .prepare(
          `SELECT * FROM security_events WHERE asset_id = ? AND workspace_id = ?
           ORDER BY created_at DESC LIMIT 60`
        )
        .all(asset.id, user.workspaceId),
    ]);

    const findings = rawFindings.map((f) => ({
      ...f,
      fixGuide: getFixGuide(f.remediation_slug, asset.stack_type),
    }));

    const incidents = rawIncidents.map((inc) => ({
      ...inc,
      fixGuide: getFixGuide(inc.remediation_slug, asset.stack_type),
    }));

    return NextResponse.json({
      asset,
      apiKeys,
      scanRuns,
      findings,
      incidents,
      events,
    });
  } catch (error) {
    return errorResponse(error, "Failed to load asset details.");
  }
}

export async function PATCH(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  try {
    const user = await requireAuthUser();
    if (user.role === "viewer") {
      throw new HttpError(403, "Viewers cannot modify assets.", "FORBIDDEN");
    }

    const { id } = await context.params;
    const db = await getDb();
    const existing = await db
      .prepare("SELECT * FROM assets WHERE id = ? AND workspace_id = ?")
      .get<{
        id: string;
        name: string;
        stack_type: string;
        webhook_url: string | null;
        scan_interval_hours: number;
        brute_force_threshold: number;
        badge_enabled?: number;
        public_report_token?: string | null;
      }>(id, user.workspaceId);

    if (!existing) {
      throw new HttpError(404, "Asset not found.", "NOT_FOUND");
    }

    const body = await request.json().catch(() => null);
    const parsed = UpdateAssetSchema.safeParse(body);
    if (!parsed.success) {
      throw new HttpError(400, parsed.error.issues[0]?.message ?? "Invalid update payload.");
    }

    let nextWebhook = existing.webhook_url;
    if (parsed.data.webhookUrl !== undefined) {
      const cleaned = parsed.data.webhookUrl?.trim() || null;
      if (cleaned) {
        try {
          await assertSafePublicUrl(cleaned);
        } catch (err) {
          throw new HttpError(
            400,
            err instanceof Error ? `Invalid webhook URL: ${err.message}` : "Invalid webhook URL."
          );
        }
      }
      nextWebhook = cleaned;
    }

    const nextBadgeEnabled =
      parsed.data.badgeEnabled !== undefined
        ? parsed.data.badgeEnabled
          ? 1
          : 0
        : (existing.badge_enabled ?? 0);

    let nextReportToken = existing.public_report_token ?? null;
    if (parsed.data.shareReport === true && !nextReportToken) {
      nextReportToken = `rep_${crypto.randomBytes(16).toString("hex")}`;
    } else if (parsed.data.shareReport === false) {
      nextReportToken = null;
    }

    await db
      .prepare(
        `UPDATE assets
         SET name = ?, stack_type = ?, webhook_url = ?, scan_interval_hours = ?, brute_force_threshold = ?, badge_enabled = ?, public_report_token = ?
         WHERE id = ? AND workspace_id = ?`
      )
      .run(
        parsed.data.name ?? existing.name,
        parsed.data.stackType ?? existing.stack_type,
        nextWebhook,
        parsed.data.scanIntervalHours ?? existing.scan_interval_hours ?? 0,
        parsed.data.bruteForceThreshold ?? existing.brute_force_threshold ?? 5,
        nextBadgeEnabled,
        nextReportToken,
        id,
        user.workspaceId
      );

    const updated = await db.prepare("SELECT * FROM assets WHERE id = ?").get(id);
    return NextResponse.json({ asset: updated });
  } catch (error) {
    return errorResponse(error, "Failed to update asset.");
  }
}

export async function DELETE(
  _request: Request,
  context: { params: Promise<{ id: string }> }
) {
  try {
    const user = await requireAuthUser();
    if (user.role === "viewer") {
      throw new HttpError(403, "Viewers cannot delete assets.", "FORBIDDEN");
    }

    const { id } = await context.params;
    const db = await getDb();
    const result = await db
      .prepare("DELETE FROM assets WHERE id = ? AND workspace_id = ?")
      .run(id, user.workspaceId);

    if (result.changes === 0) {
      throw new HttpError(404, "Asset not found.", "NOT_FOUND");
    }

    return NextResponse.json({ ok: true });
  } catch (error) {
    return errorResponse(error, "Failed to delete asset.");
  }
}
