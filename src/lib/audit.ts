import { getDb } from "./db";
import { HttpError, newId, safeJsonStringify, truncateStr } from "./security";

export async function recordAuditLog(params: {
  actorUserId?: string | null;
  actorEmail?: string | null;
  action: string;
  targetType?: string | null;
  targetId?: string | null;
  ipAddress?: string | null;
  metadata?: Record<string, unknown>;
}): Promise<void> {
  try {
    const db = await getDb();
    await db
      .prepare(
        `INSERT INTO audit_logs
         (id, actor_user_id, actor_email, action, target_type, target_id, ip_address, metadata_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        newId("aud"),
        params.actorUserId ?? null,
        params.actorEmail ?? null,
        truncateStr(params.action, 80),
        params.targetType ?? null,
        params.targetId ?? null,
        params.ipAddress ? truncateStr(params.ipAddress, 64) : null,
        safeJsonStringify(params.metadata ?? {}, 2048),
        new Date().toISOString()
      );
  } catch {
    // Audit logging must never crash primary request handling
  }
}

export async function isIpBlocked(ip: string): Promise<{ blocked: boolean; reason?: string }> {
  if (!ip) return { blocked: false };
  const db = await getDb();
  const row = await db
    .prepare("SELECT ip, reason, expires_at FROM blocked_ips WHERE ip = ? LIMIT 1")
    .get<{ ip: string; reason: string; expires_at: string | null }>(ip);

  if (!row) return { blocked: false };
  if (row.expires_at && row.expires_at <= new Date().toISOString()) {
    await db.prepare("DELETE FROM blocked_ips WHERE ip = ?").run(ip);
    return { blocked: false };
  }
  return { blocked: true, reason: row.reason };
}

export async function assertIpNotBlocked(ip: string): Promise<void> {
  const status = await isIpBlocked(ip);
  if (status.blocked) {
    throw new HttpError(
      403,
      `Access denied for IP ${ip}: ${status.reason || "Blocked by administrator."}`,
      "IP_BLOCKED"
    );
  }
}
