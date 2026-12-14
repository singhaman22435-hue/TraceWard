import net from "node:net";
import { NextResponse } from "next/server";
import { z } from "zod";
import { recordAuditLog } from "@/lib/audit";
import { requirePlatformAdmin } from "@/lib/auth";
import { getDb } from "@/lib/db";
import { getClientIpFromHeaders } from "@/lib/rate-limit";
import { assertSameOrigin, errorResponse, HttpError } from "@/lib/security";

const BlockIpSchema = z.object({
  ip: z
    .string()
    .trim()
    .min(3)
    .max(64)
    .refine((v) => net.isIP(v) !== 0, "Must be a valid IPv4 or IPv6 address."),
  reason: z.string().trim().min(2).max(200).default("Blocked by administrator"),
});

const UnblockIpSchema = z.object({
  ip: z.string().trim().min(3).max(64),
});

export async function POST(request: Request) {
  try {
    assertSameOrigin(request);
    const admin = await requirePlatformAdmin();
    const body = await request.json().catch(() => null);
    const parsed = BlockIpSchema.safeParse(body);
    if (!parsed.success) {
      throw new HttpError(400, parsed.error.issues[0]?.message ?? "Invalid IP block payload.");
    }

    const db = await getDb();
    const nowIso = new Date().toISOString();
    await db
      .prepare(
        `INSERT INTO blocked_ips (ip, reason, created_by, expires_at, created_at)
         VALUES (?, ?, ?, NULL, ?)
         ON CONFLICT(ip) DO UPDATE SET reason = excluded.reason, created_by = excluded.created_by, created_at = excluded.created_at`
      )
      .run(parsed.data.ip, parsed.data.reason, admin.email, nowIso);

    await recordAuditLog({
      actorUserId: admin.id,
      actorEmail: admin.email,
      action: "admin.ip.blocked",
      targetType: "ip",
      targetId: parsed.data.ip,
      ipAddress: getClientIpFromHeaders(request.headers),
      metadata: { reason: parsed.data.reason },
    });

    return NextResponse.json({ ok: true, ip: parsed.data.ip }, { status: 201 });
  } catch (error) {
    return errorResponse(error, "Failed to block IP.");
  }
}

export async function DELETE(request: Request) {
  try {
    assertSameOrigin(request);
    const admin = await requirePlatformAdmin();
    const body = await request.json().catch(() => null);
    const parsed = UnblockIpSchema.safeParse(body);
    if (!parsed.success) {
      throw new HttpError(400, "Valid IP is required.");
    }

    const db = await getDb();
    const res = await db.prepare("DELETE FROM blocked_ips WHERE ip = ?").run(parsed.data.ip);
    if (res.changes === 0) {
      throw new HttpError(404, "Blocked IP not found.", "NOT_FOUND");
    }

    await recordAuditLog({
      actorUserId: admin.id,
      actorEmail: admin.email,
      action: "admin.ip.unblocked",
      targetType: "ip",
      targetId: parsed.data.ip,
      ipAddress: getClientIpFromHeaders(request.headers),
    });

    return NextResponse.json({ ok: true });
  } catch (error) {
    return errorResponse(error, "Failed to unblock IP.");
  }
}
