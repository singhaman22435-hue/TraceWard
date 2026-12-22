import { NextResponse } from "next/server";
import { z } from "zod";
import { assertIpNotBlocked } from "@/lib/audit";
import { getDb } from "@/lib/db";
import { diagnoseCapacityBottleneck, estimateConcurrentUsers } from "@/lib/load-tester";
import { checkSlidingWindow, getClientIpFromHeaders } from "@/lib/rate-limit";
import { errorResponse, HttpError, newId, safeJsonStringify, sha256Hex } from "@/lib/security";

const CliStageSchema = z.object({
  concurrency: z.number().int().min(1).max(100_000),
  requests: z.number().int().min(1).max(5_000_000),
  successCount: z.number().int().min(0),
  rateLimitedCount: z.number().int().min(0).default(0),
  blockedCount: z.number().int().min(0).default(0),
  errorCount: z.number().int().min(0).default(0),
  durationMs: z.number().int().min(1).max(3_600_000),
  rps: z.number().int().min(0).max(1_000_000),
  p50Ms: z.number().int().min(0).max(120_000),
  p95Ms: z.number().int().min(0).max(120_000),
  p99Ms: z.number().int().min(0).max(120_000).default(0),
  cacheHits: z.number().int().min(0).default(0),
});

const CliBenchmarkSchema = z.object({
  targetPath: z.string().trim().min(1).max(200).default("/"),
  peakConcurrency: z.number().int().min(1).max(100_000),
  totalRequests: z.number().int().min(1).max(5_000_000),
  successCount: z.number().int().min(0),
  rateLimitedCount: z.number().int().min(0).default(0),
  blockedCount: z.number().int().min(0).default(0),
  errorCount: z.number().int().min(0).default(0),
  maxRps: z.number().int().min(0).max(1_000_000),
  p50Ms: z.number().int().min(0).max(120_000),
  p95Ms: z.number().int().min(0).max(120_000),
  p99Ms: z.number().int().min(0).max(120_000).default(0),
  cacheHitRatio: z.number().int().min(0).max(100).default(0),
  stages: z.array(CliStageSchema).max(12).optional(),
});

function extractApiKey(headers: Headers): string | null {
  const direct = headers.get("x-api-key")?.trim();
  if (direct) return direct;
  const auth = headers.get("authorization")?.trim();
  if (auth && auth.toLowerCase().startsWith("bearer ")) {
    return auth.slice(7).trim();
  }
  return null;
}

export async function POST(request: Request) {
  try {
    const ip = getClientIpFromHeaders(request.headers);
    await assertIpNotBlocked(ip);

    const limit = checkSlidingWindow(`benchmark:ip:${ip}`, 30, 60 * 1000);
    if (!limit.allowed) {
      throw new HttpError(429, "Benchmark upload rate limit exceeded.", "RATE_LIMITED");
    }

    const rawKey = extractApiKey(request.headers);
    if (
      !rawKey ||
      (!rawKey.startsWith("tw_live_") && !rawKey.startsWith("sg_live_")) ||
      rawKey.length > 128
    ) {
      throw new HttpError(401, "Valid API key required (x-api-key: tw_live_... header).", "INVALID_API_KEY");
    }

    const db = await getDb();
    const keyRow = await db
      .prepare(
        `SELECT k.id AS key_id, k.asset_id, k.workspace_id
         FROM api_keys k
         WHERE k.key_hash = ? AND k.revoked_at IS NULL
         LIMIT 1`
      )
      .get<{ key_id: string; asset_id: string; workspace_id: string }>(sha256Hex(rawKey));

    if (!keyRow) {
      throw new HttpError(401, "Invalid or revoked API key.", "INVALID_API_KEY");
    }

    const body = await request.json().catch(() => null);
    const parsed = CliBenchmarkSchema.safeParse(body);
    if (!parsed.success) {
      throw new HttpError(400, parsed.error.issues[0]?.message ?? "Invalid benchmark payload.");
    }

    const d = parsed.data;
    const estimatedUsers = Math.max(
      d.peakConcurrency,
      estimateConcurrentUsers(d.maxRps)
    );
    const statusNote = diagnoseCapacityBottleneck({
      maxRps: d.maxRps,
      estimatedUsers,
      p95Ms: d.p95Ms,
      rateLimitedCount: d.rateLimitedCount,
      blockedCount: d.blockedCount,
      errorCount: d.errorCount,
      totalRequests: d.totalRequests,
      cacheHitRatio: d.cacheHitRatio,
      circuitBroken: false,
      peakConcurrency: d.peakConcurrency,
    });

    const runId = newId("lt");
    const nowIso = new Date().toISOString();

    await db.prepare("UPDATE api_keys SET last_used_at = ? WHERE id = ?").run(nowIso, keyRow.key_id);
    await db
      .prepare(
        `INSERT INTO load_test_runs
         (id, asset_id, workspace_id, source, target_path, peak_concurrency, total_requests, success_count, rate_limited_count, blocked_count, error_count, max_rps, estimated_users, p50_ms, p95_ms, p99_ms, cache_hit_ratio, status_note, stages_json, created_at)
         VALUES (?, ?, ?, 'cli_runner', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        runId,
        keyRow.asset_id,
        keyRow.workspace_id,
        d.targetPath,
        d.peakConcurrency,
        d.totalRequests,
        d.successCount,
        d.rateLimitedCount,
        d.blockedCount,
        d.errorCount,
        d.maxRps,
        estimatedUsers,
        d.p50Ms,
        d.p95Ms,
        d.p99Ms,
        d.cacheHitRatio,
        statusNote,
        safeJsonStringify(d.stages ?? [], 8192),
        nowIso
      );

    return NextResponse.json(
      {
        ok: true,
        runId,
        estimatedUsers,
        statusNote,
      },
      { status: 201 }
    );
  } catch (error) {
    return errorResponse(error, "Failed to save CLI benchmark result.");
  }
}
