import { NextResponse } from "next/server";
import { z } from "zod";
import { requireAuthUser } from "@/lib/auth";
import { getDb } from "@/lib/db";
import { recalculateAssetScore } from "@/lib/scanner";
import { errorResponse, HttpError } from "@/lib/security";

const UpdateFindingSchema = z.object({
  status: z.enum(["open", "resolved", "ignored"]),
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
    const parsed = UpdateFindingSchema.safeParse(body);
    if (!parsed.success) {
      throw new HttpError(400, "Valid status ('open', 'resolved', 'ignored') is required.");
    }

    const db = await getDb();
    const finding = await db
      .prepare("SELECT id, asset_id FROM findings WHERE id = ? AND workspace_id = ?")
      .get<{ id: string; asset_id: string }>(id, user.workspaceId);

    if (!finding) {
      throw new HttpError(404, "Finding not found.", "NOT_FOUND");
    }

    await db
      .prepare("UPDATE findings SET status = ? WHERE id = ? AND workspace_id = ?")
      .run(parsed.data.status, id, user.workspaceId);
    const securityScore = await recalculateAssetScore(finding.asset_id);

    return NextResponse.json({ ok: true, status: parsed.data.status, securityScore });
  } catch (error) {
    return errorResponse(error, "Failed to update finding.");
  }
}
