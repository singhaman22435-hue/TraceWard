import { NextResponse } from "next/server";
import { z } from "zod";
import { requireAuthUser } from "@/lib/auth";
import { getDb } from "@/lib/db";
import { assertSameOrigin, errorResponse, HttpError } from "@/lib/security";

const RevokeSchema = z.object({
  sessionId: z.string().trim().min(1).optional(),
  revokeOthers: z.boolean().optional(),
});

export async function GET() {
  try {
    const user = await requireAuthUser();
    const db = await getDb();
    const sessions = await db
      .prepare(
        `SELECT id, ip_address, user_agent, last_seen_at, expires_at, created_at
         FROM sessions
         WHERE user_id = ? AND expires_at > ?
         ORDER BY created_at DESC`
      )
      .all<{
        id: string;
        ip_address: string | null;
        user_agent: string | null;
        last_seen_at: string | null;
        expires_at: string;
        created_at: string;
      }>(user.id, new Date().toISOString());

    return NextResponse.json({
      sessions: sessions.map((s) => ({
        ...s,
        isCurrent: s.id === user.sessionId,
      })),
    });
  } catch (error) {
    return errorResponse(error, "Failed to load active sessions.");
  }
}

export async function DELETE(request: Request) {
  try {
    assertSameOrigin(request);
    const user = await requireAuthUser();
    const body = await request.json().catch(() => null);
    const parsed = RevokeSchema.safeParse(body);
    if (!parsed.success) {
      throw new HttpError(400, "Invalid session revocation request.");
    }

    const db = await getDb();
    if (parsed.data.revokeOthers) {
      const res = await db
        .prepare("DELETE FROM sessions WHERE user_id = ? AND id != ?")
        .run(user.id, user.sessionId ?? "");
      return NextResponse.json({ ok: true, revoked: res.changes });
    }

    if (parsed.data.sessionId) {
      if (parsed.data.sessionId === user.sessionId) {
        throw new HttpError(400, "Use Sign out to end your current session.");
      }
      const res = await db
        .prepare("DELETE FROM sessions WHERE id = ? AND user_id = ?")
        .run(parsed.data.sessionId, user.id);
      if (res.changes === 0) {
        throw new HttpError(404, "Session not found.", "NOT_FOUND");
      }
      return NextResponse.json({ ok: true, revoked: 1 });
    }

    throw new HttpError(400, "Specify sessionId or revokeOthers.");
  } catch (error) {
    return errorResponse(error, "Failed to revoke session.");
  }
}
