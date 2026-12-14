import { NextResponse } from "next/server";
import { z } from "zod";
import { recordAuditLog } from "@/lib/audit";
import { requireAuthUser } from "@/lib/auth";
import { getDb, withTransaction } from "@/lib/db";
import { getClientIpFromHeaders } from "@/lib/rate-limit";
import { assertSameOrigin, errorResponse, hashPassword, HttpError, newId } from "@/lib/security";

const AddMemberSchema = z.object({
  email: z.string().trim().email("Valid email address is required.").max(120),
  role: z.enum(["admin", "viewer"]).default("viewer"),
  name: z.string().trim().min(2).max(80).optional(),
  password: z.string().min(8).max(128).optional(),
});

const UpdateMemberSchema = z.object({
  userId: z.string().trim().min(1),
  role: z.enum(["admin", "viewer"]),
});

const RemoveMemberSchema = z.object({
  userId: z.string().trim().min(1),
});

export async function GET() {
  try {
    const user = await requireAuthUser();
    const db = await getDb();

    const members = await db
      .prepare(
        `SELECT wm.user_id, wm.role, wm.created_at, u.email, u.name, u.last_login_at
         FROM workspace_members wm
         JOIN users u ON u.id = wm.user_id
         WHERE wm.workspace_id = ?
         ORDER BY CASE wm.role WHEN 'owner' THEN 1 WHEN 'admin' THEN 2 ELSE 3 END, wm.created_at ASC`
      )
      .all(user.workspaceId);

    return NextResponse.json({ members });
  } catch (error) {
    return errorResponse(error, "Failed to load workspace members.");
  }
}

export async function POST(request: Request) {
  try {
    assertSameOrigin(request);
    const user = await requireAuthUser();
    if (user.role !== "owner" && user.role !== "admin") {
      throw new HttpError(403, "Only workspace owners or admins can invite members.", "FORBIDDEN");
    }

    const body = await request.json().catch(() => null);
    const parsed = AddMemberSchema.safeParse(body);
    if (!parsed.success) {
      throw new HttpError(400, parsed.error.issues[0]?.message ?? "Invalid member payload.");
    }

    const db = await getDb();
    const email = parsed.data.email.toLowerCase();
    const nowIso = new Date().toISOString();

    const existingUser = await db
      .prepare("SELECT id, email, name FROM users WHERE email = ? LIMIT 1")
      .get<{ id: string; email: string; name: string }>(email);

    let memberUserId = existingUser?.id;

    await withTransaction(async (tx) => {
      if (!memberUserId) {
        if (!parsed.data.name || !parsed.data.password) {
          throw new HttpError(
            400,
            "User is not registered yet. Provide Name and temporary Password (8+ chars) to create and add them."
          );
        }
        memberUserId = newId("usr");
        await tx
          .prepare(
            "INSERT INTO users (id, email, name, password_hash, is_platform_admin, created_at) VALUES (?, ?, ?, ?, 0, ?)"
          )
          .run(memberUserId, email, parsed.data.name, hashPassword(parsed.data.password), nowIso);
      }

      const already = await tx
        .prepare("SELECT role FROM workspace_members WHERE workspace_id = ? AND user_id = ?")
        .get<{ role: string }>(user.workspaceId, memberUserId);

      if (already) {
        throw new HttpError(409, "This user is already a member of the workspace.", "ALREADY_MEMBER");
      }

      await tx
        .prepare(
          "INSERT INTO workspace_members (workspace_id, user_id, role, created_at) VALUES (?, ?, ?, ?)"
        )
        .run(user.workspaceId, memberUserId, parsed.data.role, nowIso);
    });

    await recordAuditLog({
      actorUserId: user.id,
      actorEmail: user.email,
      action: "workspace.member_added",
      targetType: "user",
      targetId: memberUserId,
      ipAddress: getClientIpFromHeaders(request.headers),
      metadata: { workspaceId: user.workspaceId, email, role: parsed.data.role },
    });

    return NextResponse.json({ ok: true, userId: memberUserId }, { status: 201 });
  } catch (error) {
    return errorResponse(error, "Failed to add workspace member.");
  }
}

export async function PATCH(request: Request) {
  try {
    assertSameOrigin(request);
    const user = await requireAuthUser();
    if (user.role !== "owner") {
      throw new HttpError(403, "Only workspace owners can change member roles.", "FORBIDDEN");
    }

    const body = await request.json().catch(() => null);
    const parsed = UpdateMemberSchema.safeParse(body);
    if (!parsed.success) {
      throw new HttpError(400, "Valid userId and role ('admin' | 'viewer') required.");
    }

    const db = await getDb();
    const target = await db
      .prepare("SELECT role FROM workspace_members WHERE workspace_id = ? AND user_id = ?")
      .get<{ role: string }>(user.workspaceId, parsed.data.userId);

    if (!target) {
      throw new HttpError(404, "Workspace member not found.", "NOT_FOUND");
    }
    if (target.role === "owner") {
      throw new HttpError(400, "Cannot change the workspace owner's role.");
    }

    await db
      .prepare("UPDATE workspace_members SET role = ? WHERE workspace_id = ? AND user_id = ?")
      .run(parsed.data.role, user.workspaceId, parsed.data.userId);

    await recordAuditLog({
      actorUserId: user.id,
      actorEmail: user.email,
      action: "workspace.member_role_updated",
      targetType: "user",
      targetId: parsed.data.userId,
      ipAddress: getClientIpFromHeaders(request.headers),
      metadata: { workspaceId: user.workspaceId, role: parsed.data.role },
    });

    return NextResponse.json({ ok: true });
  } catch (error) {
    return errorResponse(error, "Failed to update member role.");
  }
}

export async function DELETE(request: Request) {
  try {
    assertSameOrigin(request);
    const user = await requireAuthUser();
    if (user.role !== "owner" && user.role !== "admin") {
      throw new HttpError(403, "Insufficient permissions.", "FORBIDDEN");
    }

    const body = await request.json().catch(() => null);
    const parsed = RemoveMemberSchema.safeParse(body);
    if (!parsed.success) {
      throw new HttpError(400, "userId is required.");
    }

    const db = await getDb();
    const target = await db
      .prepare("SELECT role FROM workspace_members WHERE workspace_id = ? AND user_id = ?")
      .get<{ role: string }>(user.workspaceId, parsed.data.userId);

    if (!target) {
      throw new HttpError(404, "Workspace member not found.", "NOT_FOUND");
    }
    if (target.role === "owner") {
      throw new HttpError(400, "Cannot remove the workspace owner.");
    }
    if (user.role === "admin" && target.role === "admin") {
      throw new HttpError(403, "Only the workspace owner can remove admins.", "FORBIDDEN");
    }

    await db
      .prepare("DELETE FROM workspace_members WHERE workspace_id = ? AND user_id = ?")
      .run(user.workspaceId, parsed.data.userId);

    await recordAuditLog({
      actorUserId: user.id,
      actorEmail: user.email,
      action: "workspace.member_removed",
      targetType: "user",
      targetId: parsed.data.userId,
      ipAddress: getClientIpFromHeaders(request.headers),
      metadata: { workspaceId: user.workspaceId },
    });

    return NextResponse.json({ ok: true });
  } catch (error) {
    return errorResponse(error, "Failed to remove workspace member.");
  }
}
