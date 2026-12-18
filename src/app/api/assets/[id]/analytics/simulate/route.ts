import { NextResponse } from "next/server";
import { requireAuthUser } from "@/lib/auth";
import { getDb, withTransaction } from "@/lib/db";
import { errorResponse, HttpError, newId } from "@/lib/security";

export async function POST(
  _request: Request,
  context: { params: Promise<{ id: string }> }
) {
  try {
    const user = await requireAuthUser();
    if (user.role === "viewer") {
      throw new HttpError(403, "Viewers cannot simulate traffic.", "FORBIDDEN");
    }

    const { id } = await context.params;
    const db = await getDb();
    const asset = await db
      .prepare("SELECT id FROM assets WHERE id = ? AND workspace_id = ?")
      .get<{ id: string }>(id, user.workspaceId);

    if (!asset) {
      throw new HttpError(404, "Asset not found.", "NOT_FOUND");
    }

    const nowMs = Date.now();
    const sampleEvents = [
      { daysAgo: 0, minsAgo: 2, visitor: "v_live_1", sess: "s_1", path: "/pricing", ref: "linkedin.com", dev: "desktop", br: "Chrome", dur: 145_000 },
      { daysAgo: 0, minsAgo: 3, visitor: "v_live_1", sess: "s_1", path: "/checkout", ref: "linkedin.com", dev: "desktop", br: "Chrome", dur: 92_000 },
      { daysAgo: 0, minsAgo: 15, visitor: "v_today_2", sess: "s_2", path: "/", ref: "google.com", dev: "mobile", br: "Safari", dur: 48_000 },
      { daysAgo: 0, minsAgo: 18, visitor: "v_today_2", sess: "s_2", path: "/tools/headers", ref: "google.com", dev: "mobile", br: "Safari", dur: 185_000 },
      { daysAgo: 0, minsAgo: 45, visitor: "v_today_3", sess: "s_3", path: "/docs", ref: "github.com", dev: "desktop", br: "Firefox", dur: 210_000 },
      { daysAgo: 1, minsAgo: 60, visitor: "v_d1_1", sess: "s_4", path: "/", ref: "x.com", dev: "mobile", br: "Chrome", dur: 35_000 },
      { daysAgo: 1, minsAgo: 55, visitor: "v_d1_1", sess: "s_4", path: "/pricing", ref: "x.com", dev: "mobile", br: "Chrome", dur: 120_000 },
      { daysAgo: 2, minsAgo: 120, visitor: "v_d2_1", sess: "s_5", path: "/pricing", ref: "Direct", dev: "desktop", br: "Edge", dur: 165_000 },
      { daysAgo: 2, minsAgo: 118, visitor: "v_d2_2", sess: "s_6", path: "/login", ref: "Direct", dev: "desktop", br: "Chrome", dur: 28_000 },
      { daysAgo: 4, minsAgo: 30, visitor: "v_d4_1", sess: "s_7", path: "/", ref: "google.com", dev: "desktop", br: "Chrome", dur: 64_000 },
      { daysAgo: 4, minsAgo: 28, visitor: "v_d4_1", sess: "s_7", path: "/docs", ref: "google.com", dev: "desktop", br: "Chrome", dur: 240_000 },
      { daysAgo: 5, minsAgo: 15, visitor: "v_d5_1", sess: "s_8", path: "/checkout", ref: "linkedin.com", dev: "tablet", br: "Safari", dur: 110_000 },
      { daysAgo: 9, minsAgo: 20, visitor: "v_w2_1", sess: "s_9", path: "/", ref: "github.com", dev: "desktop", br: "Chrome", dur: 52_000 },
      { daysAgo: 12, minsAgo: 40, visitor: "v_w2_2", sess: "s_10", path: "/pricing", ref: "google.com", dev: "mobile", br: "Safari", dur: 132_000 },
      { daysAgo: 16, minsAgo: 10, visitor: "v_w3_1", sess: "s_11", path: "/tools/headers", ref: "x.com", dev: "desktop", br: "Chrome", dur: 195_000 },
      { daysAgo: 22, minsAgo: 50, visitor: "v_m1_1", sess: "s_12", path: "/", ref: "Direct", dev: "desktop", br: "Firefox", dur: 44_000 },
      { daysAgo: 25, minsAgo: 25, visitor: "v_m1_2", sess: "s_13", path: "/account", ref: "Direct", dev: "desktop", br: "Chrome", dur: 88_000 },
      { daysAgo: 27, minsAgo: 15, visitor: "v_m1_3", sess: "s_14", path: "/docs", ref: "google.com", dev: "mobile", br: "Chrome", dur: 175_000 },
    ];

    await withTransaction(async (tx) => {
      for (const s of sampleEvents) {
        const ts = new Date(
          nowMs - s.daysAgo * 24 * 60 * 60 * 1000 - s.minsAgo * 60 * 1000
        ).toISOString();
        await tx
          .prepare(
            `INSERT INTO page_visits
             (id, asset_id, workspace_id, visitor_hash, session_id, path, referrer, device_type, browser, duration_ms, is_entry, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`
          )
          .run(
            newId("vis"),
            asset.id,
            user.workspaceId,
            `${s.visitor}_${asset.id.slice(0, 6)}`,
            `${s.sess}_${asset.id.slice(0, 6)}`,
            s.path,
            s.ref,
            s.dev,
            s.br,
            s.dur,
            ts,
            ts
          );
      }
    });

    return NextResponse.json({ ok: true, inserted: sampleEvents.length });
  } catch (error) {
    return errorResponse(error, "Failed to generate sample traffic.");
  }
}
