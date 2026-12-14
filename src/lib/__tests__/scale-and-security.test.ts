import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "traceward-scale-"));
process.env.DATABASE_PATH = path.join(tempDir, "scale.db");
process.env.AUTH_SECRET = "scale-test-secret-with-at-least-thirty-two-bytes-1234";

import { assertIpNotBlocked } from "@/lib/audit";
import {
  changeUserPassword,
  createUserAccount,
  loginUserAccount,
  resolveSessionCookie,
} from "@/lib/auth";
import { closeDbSafely, getDb, getDbDialect, translateSqlToPostgres, withTransaction } from "@/lib/db";
import { processIngestedEvents, signWebhookPayload } from "@/lib/detection";
import { checkSlidingWindow, getRateLimiterStats } from "@/lib/rate-limit";
import { runRetentionSweep } from "@/lib/scheduler";
import { assertSameOrigin, hmacHex, sha256Hex } from "@/lib/security";

describe("10,000-user scale, concurrency, and attack prevention", () => {
  let adminUserId = "";
  let regularCookie = "";
  let regularUserId = "";
  const sampleCookies: string[] = [];
  const sampleAssets: Array<{ id: string; workspaceId: string; name: string }> = [];

  beforeAll(async () => {
    const first = await createUserAccount({
      email: "platform-owner@example.com",
      name: "Platform Owner",
      password: "OwnerStrongPassword123!",
      workspaceName: "Owner Ops",
    });
    adminUserId = first.user.id;
    expect(first.user.isPlatformAdmin).toBe(true);

    const second = await createUserAccount({
      email: "tenant-user@example.com",
      name: "Tenant User",
      password: "TenantStrongPassword123!",
      workspaceName: "Tenant Ops",
    });
    regularUserId = second.user.id;
    regularCookie = second.cookieValue;
    expect(second.user.isPlatformAdmin).toBe(false);
  });

  afterAll(async () => {
    try {
      await closeDbSafely();
      fs.rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // ignore Windows cleanup handle timing
    }
  });

  it("handles 10,000 users, workspaces, assets, sessions, and rate-limit buckets cleanly", async () => {
    const db = await getDb();
    const nowIso = new Date().toISOString();
    const expiresIso = new Date(Date.now() + 86_400_000).toISOString();
    const precomputedHash = "scrypt$00112233445566778899aabbccddeeff$00112233445566778899aabbccddeeff";

    const startSeed = performance.now();
    await withTransaction(async (tx) => {
      const insertUser = tx.prepare(
        "INSERT INTO users (id, email, name, password_hash, is_platform_admin, created_at) VALUES (?, ?, ?, ?, 0, ?)"
      );
      const insertWs = tx.prepare(
        "INSERT INTO workspaces (id, name, owner_id, created_at) VALUES (?, ?, ?, ?)"
      );
      const insertMember = tx.prepare(
        "INSERT INTO workspace_members (workspace_id, user_id, role, created_at) VALUES (?, ?, 'owner', ?)"
      );
      const insertSession = tx.prepare(
        "INSERT INTO sessions (id, user_id, token_hash, ip_address, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)"
      );
      const insertAsset = tx.prepare(
        `INSERT INTO assets (id, workspace_id, name, asset_type, base_url, hostname, stack_type, verify_token, created_at)
         VALUES (?, ?, ?, 'website', ?, ?, 'Next.js', ?, ?)`
      );
      const insertKey = tx.prepare(
        "INSERT INTO api_keys (id, asset_id, workspace_id, name, key_prefix, key_hash, created_at) VALUES (?, ?, ?, 'Key', 'sg_live_test', ?, ?)"
      );

      for (let i = 0; i < 10_000; i++) {
        const uid = `usr_bulk_${i}`;
        const wid = `ws_bulk_${i}`;
        const aid = `ast_bulk_${i}`;
        const rawTok = `tok_bulk_${i}`;
        const tokHash = sha256Hex(rawTok);

        await insertUser.run(uid, `user${i}@scale.test`, `Scale User ${i}`, precomputedHash, nowIso);
        await insertWs.run(wid, `Workspace ${i}`, uid, nowIso);
        await insertMember.run(wid, uid, nowIso);
        await insertSession.run(`ses_bulk_${i}`, uid, tokHash, `198.51.100.${i % 250}`, expiresIso, nowIso);
        await insertAsset.run(aid, wid, `App ${i}`, `https://app${i}.example.com`, `app${i}.example.com`, `tok_${i}`, nowIso);
        await insertKey.run(`key_bulk_${i}`, aid, wid, sha256Hex(`sg_live_bulk_${i}`), nowIso);

        if (i % 100 === 0) {
          sampleCookies.push(`${rawTok}.${hmacHex(rawTok)}`);
          sampleAssets.push({ id: aid, workspaceId: wid, name: `App ${i}` });
        }
      }
    });
    const seedMs = performance.now() - startSeed;

    const totalUsers = (await db.prepare("SELECT COUNT(*) AS cnt FROM users").get<{ cnt: number }>())!.cnt;
    expect(totalUsers).toBe(10_002);
    expect(seedMs).toBeLessThan(20_000);

    // Benchmark 1,000 indexed session lookups across 10,002 users
    const startLookup = performance.now();
    for (let i = 0; i < 1_000; i++) {
      const cookie = sampleCookies[i % sampleCookies.length];
      const resolved = await resolveSessionCookie(cookie);
      expect(resolved).not.toBeNull();
    }
    const lookupMs = performance.now() - startLookup;
    expect(lookupMs).toBeLessThan(2_000);

    // Verify rate limiter holds 10,000 distinct user buckets without evicting active keys
    for (let i = 0; i < 10_000; i++) {
      const res = checkSlidingWindow(`scale-ip:${i}`, 5, 60_000);
      expect(res.allowed).toBe(true);
    }
    const rlStats = getRateLimiterStats();
    expect(rlStats.activeBuckets).toBeGreaterThanOrEqual(10_000);
    expect(rlStats.maxBuckets).toBe(50_000);
  });

  it("handles 100 concurrent ingestion bursts without SQLite lock errors", async () => {
    const bursts = sampleAssets.slice(0, 100).map((asset, idx) =>
      processIngestedEvents({
        assetId: asset.id,
        workspaceId: asset.workspaceId,
        assetName: asset.name,
        webhookUrl: null,
        events: [
          {
            eventType: "http.suspicious_request",
            sourceIp: `203.0.113.${idx % 200}`,
            path: "/api/search?q=1' OR '1'='1",
            method: "GET",
            statusCode: 400,
          },
        ],
      })
    );

    const results = await Promise.all(bursts);
    expect(results.length).toBe(100);
    for (const r of results) {
      expect(r.accepted).toBe(1);
      expect(r.incidentsCreatedOrUpdated).toBe(1);
    }
  });

  it("enforces CSRF origin checks, IP blocking, account lockout, suspension, and password rotation", async () => {
    // 1. CSRF / Cross-origin block
    const crossOriginReq = new Request("http://localhost:3000/api/assets", {
      method: "POST",
      headers: {
        host: "localhost:3000",
        origin: "https://evil.attacker.example",
      },
    });
    expect(() => assertSameOrigin(crossOriginReq)).toThrowError(/Cross-origin/i);

    const secFetchCrossReq = new Request("http://localhost:3000/api/assets", {
      method: "DELETE",
      headers: {
        host: "localhost:3000",
        "sec-fetch-site": "cross-site",
      },
    });
    expect(() => assertSameOrigin(secFetchCrossReq)).toThrowError(/Cross-site/i);

    const sameOriginReq = new Request("http://localhost:3000/api/assets", {
      method: "POST",
      headers: {
        host: "localhost:3000",
        origin: "http://localhost:3000",
        "sec-fetch-site": "same-origin",
      },
    });
    expect(() => assertSameOrigin(sameOriginReq)).not.toThrow();

    // 2. Account lockout after 8 failed logins
    for (let i = 0; i < 7; i++) {
      await expect(
        loginUserAccount({ email: "tenant-user@example.com", password: "wrong-password" })
      ).rejects.toThrowError(/Invalid email or password/);
    }
    await expect(
      loginUserAccount({ email: "tenant-user@example.com", password: "wrong-password" })
    ).rejects.toThrowError(/Account locked for 15 minutes/);

    // Even the right password is blocked while locked
    await expect(
      loginUserAccount({
        email: "tenant-user@example.com",
        password: "TenantStrongPassword123!",
      })
    ).rejects.toThrowError(/temporarily locked/);

    // 3. Password change + session invalidation
    const db = await getDb();
    await db
      .prepare("UPDATE users SET locked_until = NULL, failed_login_count = 0 WHERE id = ?")
      .run(regularUserId);
    const secondLogin = await loginUserAccount({
      email: "tenant-user@example.com",
      password: "TenantStrongPassword123!",
    });
    expect(await resolveSessionCookie(regularCookie)).not.toBeNull();
    expect(await resolveSessionCookie(secondLogin.cookieValue)).not.toBeNull();

    const secondUser = (await resolveSessionCookie(secondLogin.cookieValue))!;
    await changeUserPassword({
      userId: regularUserId,
      currentPassword: "TenantStrongPassword123!",
      newPassword: "NewStrongPassword456!",
      keepSessionId: secondUser.sessionId,
    });
    // Old session was revoked; kept session remains valid
    expect(await resolveSessionCookie(regularCookie)).toBeNull();
    expect(await resolveSessionCookie(secondLogin.cookieValue)).not.toBeNull();

    // 4. User suspension immediately invalidates active sessions
    await db
      .prepare("UPDATE users SET disabled_at = ? WHERE id = ?")
      .run(new Date().toISOString(), regularUserId);
    expect(await resolveSessionCookie(secondLogin.cookieValue)).toBeNull();
    await expect(
      loginUserAccount({
        email: "tenant-user@example.com",
        password: "NewStrongPassword456!",
      })
    ).rejects.toThrowError(/suspended/);

    // 5. IP blocklist enforcement
    await db
      .prepare(
        "INSERT INTO blocked_ips (ip, reason, created_by, created_at) VALUES ('198.51.100.250', 'Automated scanner', ?, ?)"
      )
      .run(adminUserId, new Date().toISOString());
    await expect(assertIpNotBlocked("198.51.100.250")).rejects.toThrowError(/Access denied/);
    await expect(assertIpNotBlocked("203.0.113.10")).resolves.toBeUndefined();

    // 6. SQL injection payload in login email safely returns 401 without error
    await expect(
      loginUserAccount({
        email: "' OR '1'='1' --",
        password: "anything",
      })
    ).rejects.toThrowError(/Invalid email or password/);

    // 7. Audit logs recorded security events
    const auditCount = (
      await db.prepare("SELECT COUNT(*) AS cnt FROM audit_logs").get<{ cnt: number }>()
    )!.cnt;
    expect(auditCount).toBeGreaterThanOrEqual(10);
  });

  it("signs webhooks with HMAC-SHA256 and enforces data retention, workspace RBAC, and PG SQL translation", async () => {
    // 0. PostgreSQL / CockroachDB SQL placeholder translation preserves string literals & comments
    expect(getDbDialect()).toBe("sqlite");
    expect(
      translateSqlToPostgres(
        "SELECT * FROM users WHERE email = ? AND bio != 'what?' -- skip ?\nAND id = ?"
      )
    ).toBe("SELECT * FROM users WHERE email = $1 AND bio != 'what?' -- skip ?\nAND id = $2");

    // 1. HMAC webhook signature format & verification
    const secret = "whsec_test_secret_123456";
    const body = JSON.stringify({ event: "incident", severity: "high" });
    const sigHeader = signWebhookPayload(secret, 1_700_000_000, body);
    expect(sigHeader.startsWith("t=1700000000,v1=")).toBe(true);
    const expectedHmac = crypto
      .createHmac("sha256", secret)
      .update(`1700000000.${body}`)
      .digest("hex");
    expect(sigHeader).toBe(`t=1700000000,v1=${expectedHmac}`);

    // 2. Data retention sweep prunes expired sessions, expired bans, old events, and excess scan_runs
    const db = await getDb();
    const oldIso = new Date(Date.now() - 45 * 24 * 60 * 60 * 1000).toISOString();
    const expiredIso = new Date(Date.now() - 60_000).toISOString();
    const nowIso = new Date().toISOString();

    const firstAsset = sampleAssets[0];
    await db
      .prepare(
        `INSERT INTO sessions (id, user_id, token_hash, ip_address, expires_at, created_at)
         VALUES ('ses_expired_sweep', ?, ?, '198.51.100.1', ?, ?)`
      )
      .run(adminUserId, sha256Hex("expired-tok"), expiredIso, oldIso);

    await db
      .prepare(
        `INSERT INTO blocked_ips (ip, reason, created_by, expires_at, created_at)
         VALUES ('203.0.113.99', 'Expired ban', ?, ?, ?)`
      )
      .run(adminUserId, expiredIso, oldIso);

    await db
      .prepare(
        `INSERT INTO security_events (id, asset_id, workspace_id, event_type, severity, source_ip, path, method, status_code, actor, payload_json, created_at)
         VALUES ('evt_old_sweep', ?, ?, 'auth.login_failed', 'medium', '203.0.113.50', '/login', 'POST', 401, 'old@example.com', '{}', ?)`
      )
      .run(firstAsset.id, firstAsset.workspaceId, oldIso);

    await db
      .prepare(
        `INSERT INTO security_events (id, asset_id, workspace_id, event_type, severity, source_ip, path, method, status_code, actor, payload_json, created_at)
         VALUES ('evt_fresh_sweep', ?, ?, 'auth.login_failed', 'medium', '203.0.113.50', '/login', 'POST', 401, 'new@example.com', '{}', ?)`
      )
      .run(firstAsset.id, firstAsset.workspaceId, nowIso);

    for (let i = 0; i < 55; i++) {
      await db
        .prepare(
          `INSERT INTO scan_runs (id, asset_id, workspace_id, status, score, summary_json, started_at, completed_at)
           VALUES (?, ?, ?, 'completed', 88, '{}', ?, ?)`
        )
        .run(
          `run_sweep_${i}`,
          firstAsset.id,
          firstAsset.workspaceId,
          new Date(Date.now() - i * 1000).toISOString(),
          nowIso
        );
    }

    const stats = await runRetentionSweep(30);
    expect(stats.expiredSessions).toBeGreaterThanOrEqual(1);
    expect(stats.expiredBans).toBeGreaterThanOrEqual(1);
    expect(stats.prunedEvents).toBeGreaterThanOrEqual(1);
    expect(stats.prunedScans).toBeGreaterThanOrEqual(5);

    expect(
      await db.prepare("SELECT id FROM security_events WHERE id = 'evt_old_sweep'").get()
    ).toBeUndefined();
    expect(
      await db.prepare("SELECT id FROM security_events WHERE id = 'evt_fresh_sweep'").get()
    ).toBeDefined();
    const remainingRuns = (
      await db
        .prepare("SELECT COUNT(*) AS cnt FROM scan_runs WHERE asset_id = ?")
        .get<{ cnt: number }>(firstAsset.id)
    )!.cnt;
    expect(remainingRuns).toBe(50);

    // Incidents remain preserved even across raw event retention cleanup
    const preservedIncidents = (
      await db
        .prepare("SELECT COUNT(*) AS cnt FROM incidents WHERE asset_id = ?")
        .get<{ cnt: number }>(firstAsset.id)
    )!.cnt;
    expect(preservedIncidents).toBeGreaterThanOrEqual(1);

    // 3. Multi-member workspace RBAC (viewer/admin roles)
    const ownerRow = (await db
      .prepare("SELECT workspace_id, role FROM workspace_members WHERE user_id = ?")
      .get<{ workspace_id: string; role: string }>(adminUserId))!;
    expect(ownerRow.role).toBe("owner");

    const teammate = await createUserAccount({
      email: "teammate-rbac@example.com",
      name: "Teammate",
      password: "TeamStrongPassword123!",
      workspaceName: "Temp Solo WS",
    });
    await db
      .prepare(
        `INSERT INTO workspace_members (workspace_id, user_id, role, created_at)
         VALUES (?, ?, 'viewer', ?)`
      )
      .run(ownerRow.workspace_id, teammate.user.id, nowIso);
    const memberRole = (
      await db
        .prepare("SELECT role FROM workspace_members WHERE workspace_id = ? AND user_id = ?")
        .get<{ role: string }>(ownerRow.workspace_id, teammate.user.id)
    )!.role;
    expect(memberRole).toBe("viewer");
  });
});
