import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "sentinelguard-test-"));
process.env.DATABASE_PATH = path.join(tempDir, "test.db");
process.env.AUTH_SECRET = "test-secret-at-least-thirty-two-bytes-long-1234";

import { createUserAccount, loginUserAccount, resolveSessionCookie } from "@/lib/auth";
import { closeDbSafely, getDb } from "@/lib/db";
import { processIngestedEvents } from "@/lib/detection";
import { calculateSecurityScore, runExternalScan } from "@/lib/scanner";
import { newId } from "@/lib/security";

describe("Tenant isolation, scoring, and live detection engine", () => {
  let ws1 = "";
  let ws2 = "";
  let asset1 = "";

  beforeAll(async () => {
    const u1 = await createUserAccount({
      email: "alice@example.com",
      name: "Alice",
      password: "StrongPassword123!",
      workspaceName: "Alice Workspace",
    });
    const u2 = await createUserAccount({
      email: "bob@example.com",
      name: "Bob",
      password: "StrongPassword123!",
      workspaceName: "Bob Workspace",
    });

    ws1 = u1.user.workspaceId;
    ws2 = u2.user.workspaceId;

    const db = await getDb();
    asset1 = newId("ast");
    await db
      .prepare(
        `INSERT INTO assets (id, workspace_id, name, asset_type, base_url, hostname, stack_type, verify_token, created_at)
         VALUES (?, ?, 'Alice Store', 'website', 'https://example.com', 'example.com', 'Next.js', 'sg-verify-test', ?)`
      )
      .run(asset1, ws1, new Date().toISOString());
  });

  afterAll(async () => {
    try {
      await closeDbSafely();
      fs.rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // ignore cleanup errors on Windows file locks
    }
  });

  it("authenticates users and verifies signed session cookies", async () => {
    const login = await loginUserAccount({ email: "alice@example.com", password: "StrongPassword123!" });
    const resolved = await resolveSessionCookie(login.cookieValue);
    expect(resolved?.email).toBe("alice@example.com");
    expect(resolved?.workspaceId).toBe(ws1);

    // Tampered cookie fails
    expect(await resolveSessionCookie(login.cookieValue + "tamper")).toBeNull();
  });

  it("detects brute-force bursts and SQLi probes while updating security score and outbox", async () => {
    const events = [
      ...Array.from({ length: 6 }, () => ({
        eventType: "auth.login_failed" as const,
        sourceIp: "198.51.100.77",
        path: "/login",
        method: "POST",
        statusCode: 401,
        actor: "victim@example.com",
      })),
      {
        eventType: "http.suspicious_request" as const,
        sourceIp: "198.51.100.88",
        path: "/items?id=1 UNION SELECT password FROM users--",
        method: "GET",
        statusCode: 400,
      },
    ];

    const res = await processIngestedEvents({
      assetId: asset1,
      workspaceId: ws1,
      assetName: "Alice Store",
      webhookUrl: null,
      events,
    });

    expect(res.accepted).toBe(7);
    expect(res.incidentsCreatedOrUpdated).toBeGreaterThanOrEqual(2);
    expect(res.securityScore).toBeLessThan(100);

    const db = await getDb();
    const ws1Incidents = await db
      .prepare("SELECT * FROM incidents WHERE workspace_id = ?")
      .all<{ rule_code: string; summary: string }>(ws1);
    const ws2Incidents = await db
      .prepare("SELECT * FROM incidents WHERE workspace_id = ?")
      .all(ws2);
    expect(ws1Incidents.length).toBeGreaterThanOrEqual(2);
    expect(ws2Incidents.length).toBe(0);

    const bfIncident = ws1Incidents.find((i) => i.rule_code === "rule-brute-force");
    expect(bfIncident?.summary).toContain("Detected 6 failed login attempts in 5 minutes");

    const outbox = await db
      .prepare("SELECT * FROM alert_outbox WHERE workspace_id = ?")
      .all<{ channel: string; title: string; body: string }>(ws1);
    expect(outbox.length).toBeGreaterThanOrEqual(2);
    const bfOutbox = outbox.find(
      (o) => o.channel === "in_app" && o.title.includes("Brute-force")
    );
    expect(bfOutbox?.body).toContain("Detected 6 failed login attempts in 5 minutes");
  });

  it("calculates deterministic bounded security scores", () => {
    expect(calculateSecurityScore([], [])).toBe(100);
    expect(
      calculateSecurityScore(
        [
          { severity: "critical", status: "open" },
          { severity: "high", status: "resolved" },
        ],
        [{ severity: "medium", status: "open" }]
      )
    ).toBe(67);
    expect(
      calculateSecurityScore(
        Array.from({ length: 10 }, () => ({ severity: "critical", status: "open" })),
        []
      )
    ).toBe(0);
  });

  it("blocks scans on unverified assets to prevent outsiders probing other sites", async () => {
    await expect(runExternalScan(asset1, ws1)).rejects.toThrow(/VERIFICATION_REQUIRED/);
  });

  it("detects runtime browser price tampering, IDOR enumeration/probes, and mass assignment", async () => {
    const events = [
      {
        eventType: "security.price_tampering" as const,
        sourceIp: "198.51.100.91",
        path: "/api/checkout",
        method: "POST",
        statusCode: 403,
        metadata: { clientAmount: 0.01, serverAmount: 99 },
      },
      {
        eventType: "security.mass_assignment" as const,
        sourceIp: "198.51.100.92",
        path: "/api/profile",
        method: "PATCH",
        statusCode: 403,
        metadata: { rejectedFields: ["role", "isAdmin"] },
      },
      // Simulate 4 sequential 403 object lookups triggering automatic IDOR enumeration detection
      ...["101", "102", "103", "104"].map((oid) => ({
        eventType: "http.request" as const,
        sourceIp: "198.51.100.93",
        path: `/api/orders/${oid}`,
        method: "GET",
        statusCode: 403,
        actor: "attacker@example.com",
      })),
    ];

    const res = await processIngestedEvents({
      assetId: asset1,
      workspaceId: ws1,
      assetName: "Alice Store",
      webhookUrl: null,
      events,
    });

    expect(res.accepted).toBe(6);
    expect(res.incidentsCreatedOrUpdated).toBe(3);

    const db = await getDb();
    const rules = (
      await db
        .prepare("SELECT DISTINCT rule_code FROM incidents WHERE workspace_id = ?")
        .all<{ rule_code: string }>(ws1)
    ).map((r) => r.rule_code);

    expect(rules).toContain("rule-price-tampering");
    expect(rules).toContain("rule-privilege-escalation");
    expect(rules).toContain("rule-idor-probe");
  });
});
