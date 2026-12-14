import fs from "node:fs";
import { NextResponse } from "next/server";
import { requirePlatformAdmin } from "@/lib/auth";
import { getDb, getDbEngineLabel, getDbPath } from "@/lib/db";
import { getRateLimiterStats } from "@/lib/rate-limit";
import { errorResponse } from "@/lib/security";

export async function GET(request: Request) {
  try {
    await requirePlatformAdmin();
    const db = await getDb();
    const url = new URL(request.url);
    const search = (url.searchParams.get("q") ?? "").trim().toLowerCase();
    const nowIso = new Date().toISOString();

    const [
      usersCount,
      activeSessionsCount,
      workspacesCount,
      assetsCount,
      openFindingsCount,
      openIncidentsCount,
      totalEventsCount,
      blockedIpsCount,
    ] = await Promise.all([
      db.prepare("SELECT COUNT(*) AS cnt FROM users").get<{ cnt: number }>(),
      db.prepare("SELECT COUNT(*) AS cnt FROM sessions WHERE expires_at > ?").get<{ cnt: number }>(nowIso),
      db.prepare("SELECT COUNT(*) AS cnt FROM workspaces").get<{ cnt: number }>(),
      db.prepare("SELECT COUNT(*) AS cnt FROM assets").get<{ cnt: number }>(),
      db.prepare("SELECT COUNT(*) AS cnt FROM findings WHERE status = 'open'").get<{ cnt: number }>(),
      db
        .prepare("SELECT COUNT(*) AS cnt FROM incidents WHERE status IN ('open', 'investigating')")
        .get<{ cnt: number }>(),
      db.prepare("SELECT COUNT(*) AS cnt FROM security_events").get<{ cnt: number }>(),
      db.prepare("SELECT COUNT(*) AS cnt FROM blocked_ips").get<{ cnt: number }>(),
    ]);

    const stats = {
      users: usersCount?.cnt ?? 0,
      activeSessions: activeSessionsCount?.cnt ?? 0,
      workspaces: workspacesCount?.cnt ?? 0,
      assets: assetsCount?.cnt ?? 0,
      openFindings: openFindingsCount?.cnt ?? 0,
      openIncidents: openIncidentsCount?.cnt ?? 0,
      totalEvents: totalEventsCount?.cnt ?? 0,
      blockedIps: blockedIpsCount?.cnt ?? 0,
    };

    let dbSizeBytes = 0;
    if (db.dialect === "sqlite") {
      try {
        dbSizeBytes = fs.statSync(getDbPath()).size;
      } catch {
        dbSizeBytes = 0;
      }
    }

    const users = search
      ? await db
          .prepare(
            `SELECT u.id, u.email, u.name, u.is_platform_admin, u.disabled_at, u.failed_login_count,
                    u.locked_until, u.last_login_at, u.created_at,
                    w.name AS workspace_name, wm.role,
                    (SELECT COUNT(*) FROM assets a WHERE a.workspace_id = w.id) AS asset_count,
                    (SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.id AND s.expires_at > ?) AS active_sessions
             FROM users u
             LEFT JOIN workspace_members wm ON wm.user_id = u.id
             LEFT JOIN workspaces w ON w.id = wm.workspace_id
             WHERE LOWER(u.email) LIKE ? OR LOWER(u.name) LIKE ?
             ORDER BY u.created_at DESC
             LIMIT 100`
          )
          .all(nowIso, `%${search}%`, `%${search}%`)
      : await db
          .prepare(
            `SELECT u.id, u.email, u.name, u.is_platform_admin, u.disabled_at, u.failed_login_count,
                    u.locked_until, u.last_login_at, u.created_at,
                    w.name AS workspace_name, wm.role,
                    (SELECT COUNT(*) FROM assets a WHERE a.workspace_id = w.id) AS asset_count,
                    (SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.id AND s.expires_at > ?) AS active_sessions
             FROM users u
             LEFT JOIN workspace_members wm ON wm.user_id = u.id
             LEFT JOIN workspaces w ON w.id = wm.workspace_id
             ORDER BY u.created_at DESC
             LIMIT 100`
          )
          .all(nowIso);

    const [auditLogs, blockedIps] = await Promise.all([
      db.prepare("SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 80").all(),
      db.prepare("SELECT * FROM blocked_ips ORDER BY created_at DESC LIMIT 100").all(),
    ]);

    return NextResponse.json({
      stats,
      system: {
        dbSizeBytes,
        rateLimiter: getRateLimiterStats(),
        sqliteJournalMode: db.dialect === "cockroach" ? "PG" : "WAL",
        dbEngine: getDbEngineLabel(),
      },
      users,
      auditLogs,
      blockedIps,
    });
  } catch (error) {
    return errorResponse(error, "Failed to load admin overview.");
  }
}
