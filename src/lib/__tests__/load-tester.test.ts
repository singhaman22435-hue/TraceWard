import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "traceward-load-test-"));
process.env.DATABASE_PATH = path.join(tempDir, "loadtest.db");
process.env.AUTH_SECRET = "test-secret-at-least-thirty-two-bytes-long-1234";

import { createUserAccount } from "@/lib/auth";
import { closeDbSafely, getDb } from "@/lib/db";
import {
  estimateConcurrentUsers,
  percentile,
  runSafeStepRampBenchmark,
} from "@/lib/load-tester";
import { generateApiKey, newId } from "@/lib/security";
import { POST as benchmarkPost } from "@/app/api/v1/benchmark/route";

describe("Capacity & Load Benchmark Engine and CLI Sync", () => {
  let assetId = "";
  let wsId = "";
  let apiKey = "";

  beforeAll(async () => {
    const u = await createUserAccount({
      email: "capacity-owner@example.com",
      name: "Capacity Owner",
      password: "StrongPassword123!",
      workspaceName: "Capacity WS",
    });
    wsId = u.user.workspaceId;

    const db = await getDb();
    assetId = newId("ast");
    const now = new Date().toISOString();
    await db
      .prepare(
        `INSERT INTO assets (id, workspace_id, name, asset_type, base_url, hostname, stack_type, verify_token, created_at)
         VALUES (?, ?, 'Perf Site', 'website', 'https://perf.example.com', 'perf.example.com', 'Next.js', 'tw-verify-perf', ?)`
      )
      .run(assetId, wsId, now);

    const k = generateApiKey();
    apiKey = k.rawKey;
    await db
      .prepare(
        `INSERT INTO api_keys (id, asset_id, workspace_id, name, key_prefix, key_hash, created_at)
         VALUES (?, ?, ?, 'Perf CLI Key', ?, ?, ?)`
      )
      .run(newId("key"), assetId, wsId, k.keyPrefix, k.keyHash, now);
  });

  afterAll(async () => {
    try {
      await closeDbSafely();
      fs.rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // ignore teardown errors
    }
  });

  it("computes percentiles and Little's Law active user capacity accurately", () => {
    const nums = [10, 20, 30, 40, 50, 60, 70, 80, 90, 100];
    expect(percentile(nums, 50)).toBe(50);
    expect(percentile(nums, 95)).toBe(100);
    expect(percentile([], 95)).toBe(0);

    expect(estimateConcurrentUsers(125, 8)).toBe(1000);
    expect(estimateConcurrentUsers(0)).toBe(0);
  });

  it("runs step-ramp stages cleanly and triggers circuit breaker on high error rate", async () => {
    // Healthy run up to 30 concurrency
    const healthy = await runSafeStepRampBenchmark({
      baseUrl: "https://perf.example.com",
      targetPath: "/pricing",
      maxConcurrency: 30,
      requester: async () => ({ status: 200, latencyMs: 42, cacheHit: true }),
    });
    expect(healthy.stages.map((s) => s.concurrency)).toEqual([5, 15, 30]);
    expect(healthy.totalRequests).toBe(25 + 45 + 60);
    expect(healthy.cacheHitRatio).toBe(100);
    expect(healthy.estimatedUsers).toBeGreaterThan(0);

    // Faulty server trips circuit breaker at Stage 2 (>= 15% 5xx)
    let callCount = 0;
    const broken = await runSafeStepRampBenchmark({
      baseUrl: "https://perf.example.com",
      targetPath: "/",
      maxConcurrency: 50,
      requester: async () => {
        callCount++;
        return {
          status: callCount > 25 ? 503 : 200,
          latencyMs: 65,
          cacheHit: false,
        };
      },
    });
    expect(broken.stages.length).toBe(2);
    expect(broken.stages[1].haltedByCircuitBreaker).toBe(true);
    expect(broken.peakConcurrency).toBe(15);
    expect(broken.errorCount).toBe(45);

    // WAF / Cloudflare 403 block is tracked separately from 5xx crashes
    const wafBlocked = await runSafeStepRampBenchmark({
      baseUrl: "https://perf.example.com",
      targetPath: "/",
      maxConcurrency: 30,
      requester: async () => ({ status: 403, latencyMs: 85, cacheHit: false }),
    });
    expect(wafBlocked.stages.length).toBe(1);
    expect(wafBlocked.stages[0].haltedByCircuitBreaker).toBe(true);
    expect(wafBlocked.blockedCount).toBe(25);
    expect(wafBlocked.errorCount).toBe(0);
    expect(wafBlocked.statusNote).toContain("Edge WAF / bot protection blocked");
  });

  it("accepts high-scale CLI benchmark reports via tw_live_ API key and persists load_test_runs", async () => {
    const req = new Request("http://localhost:3000/api/v1/benchmark", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-api-key": apiKey,
        "x-forwarded-for": "198.51.100.70",
      },
      body: JSON.stringify({
        targetPath: "/pricing",
        peakConcurrency: 2000,
        totalRequests: 8000,
        successCount: 7980,
        rateLimitedCount: 15,
        errorCount: 5,
        maxRps: 450,
        p50Ms: 38,
        p95Ms: 145,
        p99Ms: 310,
        cacheHitRatio: 82,
      }),
    });

    const res = await benchmarkPost(req);
    expect(res.status).toBe(201);
    const data = await res.json();
    expect(data.ok).toBe(true);
    expect(data.estimatedUsers).toBe(3600); // 450 rps * 8s

    const db = await getDb();
    const row = await db
      .prepare("SELECT source, peak_concurrency, max_rps, estimated_users FROM load_test_runs WHERE id = ?")
      .get<{ source: string; peak_concurrency: number; max_rps: number; estimated_users: number }>(
        data.runId
      );
    expect(row?.source).toBe("cli_runner");
    expect(row?.peak_concurrency).toBe(2000);
    expect(row?.estimated_users).toBe(3600);
  });
});
