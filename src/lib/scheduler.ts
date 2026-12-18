import { getDb, withTransaction } from "./db";
import { runExternalScan } from "./scanner";

declare global {
  var __sentinelSchedulerStarted: boolean | undefined;
  var __sentinelSchedulerRunningTick: boolean | undefined;
  var __tracewardLastRetentionMs: number | undefined;
}

const TICK_INTERVAL_MS = 60 * 1000;
const RETENTION_INTERVAL_MS = 6 * 60 * 60 * 1000;
const MAX_SCANS_PER_TICK = 2;

export async function runRetentionSweep(retentionDaysOverride?: number): Promise<{
  expiredSessions: number;
  expiredBans: number;
  prunedEvents: number;
  prunedScans: number;
}> {
  const db = await getDb();
  const parsedEnv = Number(process.env.TRACEWARD_RETENTION_DAYS ?? "30");
  const retentionDays =
    typeof retentionDaysOverride === "number" && retentionDaysOverride >= 1
      ? retentionDaysOverride
      : Number.isFinite(parsedEnv) && parsedEnv >= 1
        ? Math.floor(parsedEnv)
        : 30;

  const nowIso = new Date().toISOString();
  const eventCutoffIso = new Date(Date.now() - retentionDays * 24 * 60 * 60 * 1000).toISOString();
  const outboxCutoffIso = new Date(Date.now() - Math.max(retentionDays, 90) * 24 * 60 * 60 * 1000).toISOString();

  const summary = await withTransaction(async (tx) => {
    const expiredSessions = (
      await tx.prepare("DELETE FROM sessions WHERE expires_at <= ?").run(nowIso)
    ).changes;
    const expiredBans = (
      await tx
        .prepare("DELETE FROM blocked_ips WHERE expires_at IS NOT NULL AND expires_at <= ?")
        .run(nowIso)
    ).changes;
    const prunedEvents = (
      await tx.prepare("DELETE FROM security_events WHERE created_at < ?").run(eventCutoffIso)
    ).changes;
    await tx.prepare("DELETE FROM alert_outbox WHERE created_at < ?").run(outboxCutoffIso);
    await tx.prepare("DELETE FROM page_visits WHERE created_at < ?").run(outboxCutoffIso);

    // Keep at most the newest 50 scan_runs per asset
    const prunedScans = (
      await tx
        .prepare(
          `DELETE FROM scan_runs
           WHERE id NOT IN (
             SELECT sr.id FROM scan_runs sr
             WHERE (
               SELECT COUNT(*) FROM scan_runs sr2
               WHERE sr2.asset_id = sr.asset_id AND sr2.started_at >= sr.started_at
             ) <= 50
           )`
        )
        .run()
    ).changes;

    // Keep at most the newest 50 load_test_runs per asset
    await tx
      .prepare(
        `DELETE FROM load_test_runs
         WHERE id NOT IN (
           SELECT lt.id FROM load_test_runs lt
           WHERE (
             SELECT COUNT(*) FROM load_test_runs lt2
             WHERE lt2.asset_id = lt.asset_id AND lt2.created_at >= lt.created_at
           ) <= 50
         )`
      )
      .run();

    return { expiredSessions, expiredBans, prunedEvents, prunedScans };
  });

  if (db.dialect === "sqlite") {
    try {
      await db.exec("PRAGMA optimize");
    } catch {
      // Non-fatal
    }
  }

  return summary;
}

async function runDueScheduledScans() {
  if (globalThis.__sentinelSchedulerRunningTick) return;
  globalThis.__sentinelSchedulerRunningTick = true;

  try {
    const db = await getDb();
    const nowMs = Date.now();

    if (
      !globalThis.__tracewardLastRetentionMs ||
      nowMs - globalThis.__tracewardLastRetentionMs >= RETENTION_INTERVAL_MS
    ) {
      globalThis.__tracewardLastRetentionMs = nowMs;
      await runRetentionSweep();
    }

    const candidates = await db
      .prepare(
        `SELECT id, workspace_id, scan_interval_hours, last_scan_at
         FROM assets
         WHERE scan_interval_hours > 0 AND verified_at IS NOT NULL`
      )
      .all<{
        id: string;
        workspace_id: string;
        scan_interval_hours: number;
        last_scan_at: string | null;
      }>();

    let executed = 0;

    for (const asset of candidates) {
      if (executed >= MAX_SCANS_PER_TICK) break;
      const intervalMs = asset.scan_interval_hours * 60 * 60 * 1000;
      const lastMs = asset.last_scan_at ? Date.parse(asset.last_scan_at) : 0;
      if (!asset.last_scan_at || Number.isNaN(lastMs) || nowMs - lastMs >= intervalMs) {
        executed++;
        try {
          await runExternalScan(asset.id, asset.workspace_id);
        } catch {
          // Non-fatal: failure is already recorded in scan_runs
        }
      }
    }
  } catch {
    // Never allow background scheduler tick to crash process
  } finally {
    globalThis.__sentinelSchedulerRunningTick = false;
  }
}

export function ensureBackgroundScheduler(): void {
  if (process.env.NODE_ENV === "test" || process.env.VITEST) return;
  if (globalThis.__sentinelSchedulerStarted) return;
  globalThis.__sentinelSchedulerStarted = true;

  const timer = setInterval(() => {
    void runDueScheduledScans();
  }, TICK_INTERVAL_MS);
  timer.unref();
}
