import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "traceward-analytics-test-"));
process.env.DATABASE_PATH = path.join(tempDir, "analytics.db");
process.env.AUTH_SECRET = "test-secret-at-least-thirty-two-bytes-long-1234";

import { createUserAccount } from "@/lib/auth";
import { closeDbSafely, getDb } from "@/lib/db";
import { generateApiKey, generateTrackingToken, newId, sha256Hex } from "@/lib/security";
import { POST as ingestPost } from "@/app/api/v1/ingest/route";
import { POST as trackPost } from "@/app/api/v1/track/route";
import { GET as trackJsGet } from "@/app/api/v1/track.js/route";

describe("Branded API keys and Website Traffic & Duration collector", () => {
  let assetId = "";
  let wsId = "";
  let twKey = "";
  let sgLegacyKey = "";
  let trackToken = "";

  beforeAll(async () => {
    const u = await createUserAccount({
      email: "analytics-owner@example.com",
      name: "Owner",
      password: "StrongPassword123!",
      workspaceName: "Analytics WS",
    });
    wsId = u.user.workspaceId;

    const db = await getDb();
    assetId = newId("ast");
    trackToken = generateTrackingToken();
    const now = new Date().toISOString();

    await db
      .prepare(
        `INSERT INTO assets (id, workspace_id, name, asset_type, base_url, hostname, stack_type, verify_token, tracking_token, created_at)
         VALUES (?, ?, 'Shop Site', 'website', 'https://shop.example.com', 'shop.example.com', 'Next.js', 'tw-verify-shop', ?, ?)`
      )
      .run(assetId, wsId, trackToken, now);

    const k1 = generateApiKey();
    twKey = k1.rawKey;
    await db
      .prepare(
        `INSERT INTO api_keys (id, asset_id, workspace_id, name, key_prefix, key_hash, created_at)
         VALUES (?, ?, ?, 'New Branded Key', ?, ?, ?)`
      )
      .run(newId("key"), assetId, wsId, k1.keyPrefix, k1.keyHash, now);

    sgLegacyKey = "sg_live_legacycompatkey1234567890";
    await db
      .prepare(
        `INSERT INTO api_keys (id, asset_id, workspace_id, name, key_prefix, key_hash, created_at)
         VALUES (?, ?, ?, 'Legacy Key', 'sg_live_legacy', ?, ?)`
      )
      .run(newId("key"), assetId, wsId, sha256Hex(sgLegacyKey), now);
  });

  afterAll(async () => {
    try {
      await closeDbSafely();
      fs.rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // ignore teardown errors
    }
  });

  it("accepts both tw_live_ and legacy sg_live_ keys on /api/v1/ingest", async () => {
    const reqNew = new Request("http://localhost:3000/api/v1/ingest", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-api-key": twKey,
        "x-forwarded-for": "198.51.100.12",
      },
      body: JSON.stringify({ eventType: "http.request", path: "/pricing", method: "GET", statusCode: 200 }),
    });
    const rNew = await ingestPost(reqNew);
    expect(rNew.status).toBe(202);

    const reqLegacy = new Request("http://localhost:3000/api/v1/ingest", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-api-key": sgLegacyKey,
        "x-forwarded-for": "198.51.100.13",
      },
      body: JSON.stringify({ eventType: "http.request", path: "/pricing", method: "GET", statusCode: 200 }),
    });
    const rLegacy = await ingestPost(reqLegacy);
    expect(rLegacy.status).toBe(202);
  });

  it("serves /api/v1/track.js and records pageviews + time spent while blocking wrong origins", async () => {
    const jsRes = trackJsGet();
    expect(jsRes.status).toBe(200);
    const scriptText = await jsRes.text();
    expect(scriptText).toContain("tw_trk_");
    expect(scriptText).toContain("sendBeacon");

    // Wrong origin rejected with 403 ORIGIN_MISMATCH
    const badOriginReq = new Request("http://localhost:3000/api/v1/track", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: "https://unrelated-evil.org",
        host: "localhost:3000",
        "x-forwarded-for": "198.51.100.51",
      },
      body: JSON.stringify({
        key: trackToken,
        visitId: "visit_0001",
        sessionId: "sess_0001",
        action: "enter",
        path: "/pricing",
      }),
    });
    const badRes = await trackPost(badOriginReq);
    expect(badRes.status).toBe(403);

    // Legit site enter event
    const enterReq = new Request("http://localhost:3000/api/v1/track", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: "https://shop.example.com",
        host: "localhost:3000",
        "user-agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/130.0.0.0",
        "x-forwarded-for": "198.51.100.52",
      },
      body: JSON.stringify({
        key: trackToken,
        visitId: "visit_0002",
        sessionId: "sess_0002",
        action: "enter",
        path: "/pricing?utm=social",
        referrer: "https://www.linkedin.com/feed",
      }),
    });
    const rEnter = await trackPost(enterReq);
    expect(rEnter.status).toBe(202);

    // Exit beacon updating duration spent (94 seconds)
    const leaveReq = new Request("http://localhost:3000/api/v1/track", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: "https://shop.example.com",
        host: "localhost:3000",
        "user-agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/130.0.0.0",
        "x-forwarded-for": "198.51.100.52",
      },
      body: JSON.stringify({
        key: trackToken,
        visitId: "visit_0002",
        sessionId: "sess_0002",
        action: "leave",
        path: "/pricing",
        durationMs: 94000,
      }),
    });
    const rLeave = await trackPost(leaveReq);
    expect(rLeave.status).toBe(202);

    const db = await getDb();
    const visit = await db
      .prepare("SELECT path, referrer, device_type, browser, duration_ms FROM page_visits WHERE asset_id = ? LIMIT 1")
      .get<{
        path: string;
        referrer: string;
        device_type: string;
        browser: string;
        duration_ms: number;
      }>(assetId);
    expect(visit?.path).toBe("/pricing");
    expect(visit?.referrer).toBe("linkedin.com");
    expect(visit?.device_type).toBe("desktop");
    expect(visit?.browser).toBe("Chrome");
    expect(visit?.duration_ms).toBe(94000);
  });
});
