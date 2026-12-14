import { NextResponse } from "next/server";
import { z } from "zod";
import { requireAuthUser } from "@/lib/auth";
import { getDb } from "@/lib/db";
import { publishWorkspaceEvent } from "@/lib/event-bus";
import { recalculateAssetScore } from "@/lib/scanner";
import { errorResponse, HttpError } from "@/lib/security";

const UpdateIncidentSchema = z.object({
  status: z.enum(["open", "investigating", "resolved", "ignored"]).optional(),
  notes: z.string().trim().max(1000).optional(),
});

export async function PATCH(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  try {
    const user = await requireAuthUser();
    if (user.role === "viewer") {
      throw new HttpError(403, "Forbidden", "FORBIDDEN");
    }

    const { id } = await context.params;
    const body = await request.json().catch(() => null);
    const parsed = UpdateIncidentSchema.safeParse(body);
    if (!parsed.success) {
      throw new HttpError(400, "Invalid incident update payload.");
    }

    const db = await getDb();
    const incident = await db
      .prepare("SELECT id, asset_id, status, notes FROM incidents WHERE id = ? AND workspace_id = ?")
      .get<{ id: string; asset_id: string; status: string; notes: string | null }>(
        id,
        user.workspaceId
      );

    if (!incident) {
      throw new HttpError(404, "Incident not found.", "NOT_FOUND");
    }

    const nextStatus = parsed.data.status ?? incident.status;
    const nextNotes = parsed.data.notes !== undefined ? parsed.data.notes : incident.notes;

    await db
      .prepare("UPDATE incidents SET status = ?, notes = ? WHERE id = ? AND workspace_id = ?")
      .run(nextStatus, nextNotes, id, user.workspaceId);

    const securityScore = await recalculateAssetScore(incident.asset_id);

    publishWorkspaceEvent({
      type: "incident",
      workspaceId: user.workspaceId,
      assetId: incident.asset_id,
      timestamp: new Date().toISOString(),
      payload: {
        id: incident.id,
        status: nextStatus,
        securityScore,
        updated: true,
      },
    });

    return NextResponse.json({ ok: true, status: nextStatus, notes: nextNotes, securityScore });
  } catch (error) {
    return errorResponse(error, "Failed to update incident.");
  }
}
