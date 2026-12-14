import { NextResponse } from "next/server";
import { requireAuthUser } from "@/lib/auth";
import { getDb } from "@/lib/db";
import { getFixGuide } from "@/lib/fix-guides";
import { errorResponse } from "@/lib/security";

export async function GET(request: Request) {
  try {
    const user = await requireAuthUser();
    const url = new URL(request.url);
    const status = url.searchParams.get("status");
    const db = await getDb();

    const rows =
      status && ["open", "investigating", "resolved", "ignored"].includes(status)
        ? await db
            .prepare(
              `SELECT i.*, a.name AS asset_name, a.stack_type
               FROM incidents i
               JOIN assets a ON a.id = i.asset_id
               WHERE i.workspace_id = ? AND i.status = ?
               ORDER BY i.last_seen_at DESC
               LIMIT 100`
            )
            .all<Record<string, unknown> & { remediation_slug: string; stack_type: string }>(
              user.workspaceId,
              status
            )
        : await db
            .prepare(
              `SELECT i.*, a.name AS asset_name, a.stack_type
               FROM incidents i
               JOIN assets a ON a.id = i.asset_id
               WHERE i.workspace_id = ?
               ORDER BY i.last_seen_at DESC
               LIMIT 100`
            )
            .all<Record<string, unknown> & { remediation_slug: string; stack_type: string }>(
              user.workspaceId
            );

    const incidents = rows.map((row) => ({
      ...row,
      fixGuide: getFixGuide(row.remediation_slug, row.stack_type),
    }));

    return NextResponse.json({ incidents });
  } catch (error) {
    return errorResponse(error, "Failed to load incidents.");
  }
}
