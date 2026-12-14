import { NextResponse } from "next/server";
import { z } from "zod";
import { recordAuditLog } from "@/lib/audit";
import { requirePlatformAdmin } from "@/lib/auth";
import { getDb, withTransaction } from "@/lib/db";
import { getClientIpFromHeaders } from "@/lib/rate-limit";
import { assertSameOrigin, errorResponse, HttpError } from "@/lib/security";

const AdminUserActionSchema = z.object({
  action: z.enum(["suspend", "unsuspend", "unlock", "revoke_sessions", "promote_admin", "demote_admin"]),
});

export async function PATCH(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  try {
    assertSameOrigin(request);
    const admin = await requirePlatformAdmin();
    const { id: targetUserId } = await context.params;

    const body = await request.json().catch(() => null);
    const parsed = AdminUserActionSchema.safeParse(body);
    if (!parsed.success) {
      throw new HttpError(400, "Invalid admin user action.");
    }

    const db = await getDb();
    const target = await db
      .prepare("SELECT id, email, is_platform_admin, disabled_at FROM users WHERE id = ?")
      .get<{ id: string; email: string; is_platform_admin: number; disabled_at: string | null }>(
        targetUserId
      );

    if (!target) {
      throw new HttpError(404, "User not found.", "NOT_FOUND");
    }

    if (
      target.id === admin.id &&
      (parsed.data.action === "suspend" || parsed.data.action === "demote_admin")
    ) {
      throw new HttpError(400, "You cannot suspend or demote your own admin account.");
    }

    const nowIso = new Date().toISOString();
    await withTransaction(async (tx) => {
      switch (parsed.data.action) {
        case "suspend":
          await tx.prepare("UPDATE users SET disabled_at = ? WHERE id = ?").run(nowIso, target.id);
          await tx.prepare("DELETE FROM sessions WHERE user_id = ?").run(target.id);
          break;
        case "unsuspend":
          await tx
            .prepare(
              "UPDATE users SET disabled_at = NULL, failed_login_count = 0, locked_until = NULL WHERE id = ?"
            )
            .run(target.id);
          break;
        case "unlock":
          await tx
            .prepare("UPDATE users SET failed_login_count = 0, locked_until = NULL WHERE id = ?")
            .run(target.id);
          break;
        case "revoke_sessions":
          await tx.prepare("DELETE FROM sessions WHERE user_id = ?").run(target.id);
          break;
        case "promote_admin":
          await tx.prepare("UPDATE users SET is_platform_admin = 1 WHERE id = ?").run(target.id);
          break;
        case "demote_admin":
          await tx.prepare("UPDATE users SET is_platform_admin = 0 WHERE id = ?").run(target.id);
          break;
      }
    });

    await recordAuditLog({
      actorUserId: admin.id,
      actorEmail: admin.email,
      action: `admin.user.${parsed.data.action}`,
      targetType: "user",
      targetId: target.id,
      ipAddress: getClientIpFromHeaders(request.headers),
      metadata: { targetEmail: target.email },
    });

    return NextResponse.json({ ok: true });
  } catch (error) {
    return errorResponse(error, "Failed to apply admin action.");
  }
}
