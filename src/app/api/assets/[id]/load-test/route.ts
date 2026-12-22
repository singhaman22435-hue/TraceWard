import { NextResponse } from "next/server";
import { z } from "zod";
import { recordAuditLog } from "@/lib/audit";
import { requireAuthUser } from "@/lib/auth";
import { getDb } from "@/lib/db";
import { runSafeStepRampBenchmark } from "@/lib/load-tester";
import { checkSlidingWindow, getClientIpFromHeaders } from "@/lib/rate-limit";
import { assertSameOrigin, errorResponse, HttpError, newId, safeJsonStringify } from "@/lib/security";

const RunLoadTestSchema = z.object({
  path: z.string().trim().min(1).max(200).default("/"),
  maxConcurrency: z.union([z.literal(15), z.literal(30), z.literal(50)]).default(30),
});

export async function GET(
  _request: Request,
  context: { params: Promise<{ id: string }> }
) {
  try {
    const user = await requireAuthUser();
    const { id } = await context.params;
    const db = await getDb();

    const asset = await db
      .prepare("SELECT id, verified_at, base_url, hostname FROM assets WHERE id = ? AND workspace_id = ?")
      .get<{ id: string; verified_at: string | null; base_url: string; hostname: string }>(
        id,
        user.workspaceId
      );

    if (!asset) {
      throw new HttpError(404, "Asset not found.", "NOT_FOUND");
    }

    const runs = await db
      .prepare(
        `SELECT * FROM load_test_runs
         WHERE asset_id = ? AND workspace_id = ?
         ORDER BY created_at DESC
         LIMIT 20`
      )
      .all(asset.id, user.workspaceId);

    return NextResponse.json({
      verified: Boolean(asset.verified_at),
      runs,
    });
  } catch (error) {
    return errorResponse(error, "Failed to load capacity benchmark history.");
  }
}

export async function POST(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  try {
    assertSameOrigin(request);
    const user = await requireAuthUser();
    if (user.role === "viewer") {
      throw new HttpError(403, "Viewers cannot run capacity tests.", "FORBIDDEN");
    }

    const { id } = await context.params;
    const db = await getDb();
    const asset = await db
      .prepare("SELECT id, name, base_url, verified_at FROM assets WHERE id = ? AND workspace_id = ?")
      .get<{ id: string; name: string; base_url: string; verified_at: string | null }>(
        id,
        user.workspaceId
      );

    if (!asset) {
      throw new HttpError(404, "Asset not found.", "NOT_FOUND");
    }

    if (!asset.verified_at) {
      throw new HttpError(
        403,
        "Verify domain ownership or connect your TraceWard API key before running capacity load tests so third-party websites cannot be stressed.",
        "VERIFICATION_REQUIRED"
      );
    }

    const cooldown = checkSlidingWindow(`loadtest:asset:${asset.id}`, 1, 2 * 60 * 1000);
    if (!cooldown.allowed) {
      throw new HttpError(
        429,
        "Please wait 2 minutes between built-in capacity benchmarks for this asset.",
        "LOAD_TEST_COOLDOWN"
      );
    }

    const wsLimit = checkSlidingWindow(`loadtest:ws:${user.workspaceId}`, 10, 60 * 60 * 1000);
    if (!wsLimit.allowed) {
      throw new HttpError(
        429,
        "Hourly built-in capacity test limit (10/hr) reached. Use the Local CLI Runner tab for unlimited high-scale runs.",
        "RATE_LIMITED"
      );
    }

    const body = await request.json().catch(() => ({}));
    const parsed = RunLoadTestSchema.safeParse(body);
    if (!parsed.success) {
      throw new HttpError(400, parsed.error.issues[0]?.message ?? "Invalid capacity test options.");
    }

    const summary = await runSafeStepRampBenchmark({
      baseUrl: asset.base_url,
      targetPath: parsed.data.path,
      maxConcurrency: parsed.data.maxConcurrency,
    });

    const runId = newId("lt");
    const nowIso = new Date().toISOString();

    await db
      .prepare(
        `INSERT INTO load_test_runs
         (id, asset_id, workspace_id, source, target_path, peak_concurrency, total_requests, success_count, rate_limited_count, blocked_count, error_count, max_rps, estimated_users, p50_ms, p95_ms, p99_ms, cache_hit_ratio, status_note, stages_json, created_at)
         VALUES (?, ?, ?, 'cloud_ramp', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        runId,
        asset.id,
        user.workspaceId,
        summary.targetPath,
        summary.peakConcurrency,
        summary.totalRequests,
        summary.successCount,
        summary.rateLimitedCount,
        summary.blockedCount,
        summary.errorCount,
        summary.maxRps,
        summary.estimatedUsers,
        summary.p50Ms,
        summary.p95Ms,
        summary.p99Ms,
        summary.cacheHitRatio,
        summary.statusNote,
        safeJsonStringify(summary.stages, 8192),
        nowIso
      );

    await recordAuditLog({
      actorUserId: user.id,
      actorEmail: user.email,
      action: "asset.load_test",
      targetType: "asset",
      targetId: asset.id,
      ipAddress: getClientIpFromHeaders(request.headers),
      metadata: {
        path: summary.targetPath,
        peakConcurrency: summary.peakConcurrency,
        maxRps: summary.maxRps,
        estimatedUsers: summary.estimatedUsers,
      },
    });

    const savedRun = await db.prepare("SELECT * FROM load_test_runs WHERE id = ?").get(runId);

    return NextResponse.json({
      ok: true,
      run: savedRun,
      summary,
    });
  } catch (error) {
    return errorResponse(error, "Capacity benchmark execution failed.");
  }
}
