import { NextResponse } from "next/server";
import { requireAuthUser } from "@/lib/auth";
import { getDb } from "@/lib/db";
import { errorResponse, HttpError } from "@/lib/security";

interface VisitRow {
  visitor_hash: string;
  session_id: string;
  path: string;
  referrer: string | null;
  device_type: string;
  browser: string | null;
  duration_ms: number;
  created_at: string;
  updated_at: string;
}

const RANGE_DAYS: Record<string, number> = {
  "24h": 1,
  "7d": 7,
  "30d": 30,
  "90d": 90,
};

export async function GET(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  try {
    const user = await requireAuthUser();
    const { id } = await context.params;
    const url = new URL(request.url);
    const rawRange = url.searchParams.get("range") ?? "30d";
    const range = rawRange in RANGE_DAYS ? rawRange : "30d";
    const rangeDays = RANGE_DAYS[range];

    const db = await getDb();
    const asset = await db
      .prepare("SELECT id, name, hostname, tracking_token FROM assets WHERE id = ? AND workspace_id = ?")
      .get<{ id: string; name: string; hostname: string; tracking_token: string | null }>(
        id,
        user.workspaceId
      );

    if (!asset) {
      throw new HttpError(404, "Asset not found.", "NOT_FOUND");
    }

    const nowMs = Date.now();
    const cutoff90d = new Date(nowMs - 90 * 24 * 60 * 60 * 1000).toISOString();

    const rows = await db
      .prepare(
        `SELECT visitor_hash, session_id, path, referrer, device_type, browser, duration_ms, created_at, updated_at
         FROM page_visits
         WHERE asset_id = ? AND workspace_id = ? AND created_at >= ?
         ORDER BY created_at DESC
         LIMIT 25000`
      )
      .all<VisitRow>(asset.id, user.workspaceId, cutoff90d);

    const liveCutoffMs = nowMs - 5 * 60 * 1000;
    const todayCutoffMs = nowMs - 24 * 60 * 60 * 1000;
    const weekCutoffMs = nowMs - 7 * 24 * 60 * 60 * 1000;
    const monthCutoffMs = nowMs - 30 * 24 * 60 * 60 * 1000;
    const selectedCutoffMs = nowMs - rangeDays * 24 * 60 * 60 * 1000;

    const liveSet = new Set<string>();
    const todaySet = new Set<string>();
    const weekSet = new Set<string>();
    const monthSet = new Set<string>();
    const rangeSet = new Set<string>();

    let todayViews = 0;
    let weekViews = 0;
    let monthViews = 0;
    let rangeViews = 0;
    let rangeDurationSum = 0;

    const sessionCounts = new Map<string, number>();
    const pageStats = new Map<
      string,
      { views: number; visitors: Set<string>; totalDurationMs: number }
    >();
    const refStats = new Map<string, { views: number; visitors: Set<string> }>();
    const deviceCounts = new Map<string, number>();
    const browserCounts = new Map<string, number>();

    // Prepare chart buckets
    const buckets = new Map<
      string,
      { label: string; visitors: Set<string>; views: number; durationSum: number }
    >();

    if (range === "24h") {
      for (let h = 23; h >= 0; h--) {
        const d = new Date(nowMs - h * 60 * 60 * 1000);
        const key = d.toISOString().slice(0, 13); // YYYY-MM-DDTHH
        const label = `${d.getUTCHours().toString().padStart(2, "0")}:00`;
        buckets.set(key, { label, visitors: new Set(), views: 0, durationSum: 0 });
      }
    } else {
      for (let day = rangeDays - 1; day >= 0; day--) {
        const d = new Date(nowMs - day * 24 * 60 * 60 * 1000);
        const key = d.toISOString().slice(0, 10); // YYYY-MM-DD
        const label = `${d.getUTCMonth() + 1}/${d.getUTCDate()}`;
        buckets.set(key, { label, visitors: new Set(), views: 0, durationSum: 0 });
      }
    }

    for (const r of rows) {
      const createdMs = Date.parse(r.created_at);
      const updatedMs = Date.parse(r.updated_at) || createdMs;

      if (updatedMs >= liveCutoffMs) {
        liveSet.add(r.visitor_hash);
      }
      if (createdMs >= todayCutoffMs) {
        todayViews++;
        todaySet.add(r.visitor_hash);
      }
      if (createdMs >= weekCutoffMs) {
        weekViews++;
        weekSet.add(r.visitor_hash);
      }
      if (createdMs >= monthCutoffMs) {
        monthViews++;
        monthSet.add(r.visitor_hash);
      }

      if (createdMs < selectedCutoffMs) continue;

      rangeViews++;
      rangeSet.add(r.visitor_hash);
      const dur = Math.max(0, Number(r.duration_ms) || 0);
      rangeDurationSum += dur;

      sessionCounts.set(r.session_id, (sessionCounts.get(r.session_id) ?? 0) + 1);

      const pageEntry = pageStats.get(r.path) ?? {
        views: 0,
        visitors: new Set<string>(),
        totalDurationMs: 0,
      };
      pageEntry.views++;
      pageEntry.visitors.add(r.visitor_hash);
      pageEntry.totalDurationMs += dur;
      pageStats.set(r.path, pageEntry);

      const refKey = r.referrer || "Direct";
      const refEntry = refStats.get(refKey) ?? { views: 0, visitors: new Set<string>() };
      refEntry.views++;
      refEntry.visitors.add(r.visitor_hash);
      refStats.set(refKey, refEntry);

      const devKey = r.device_type || "desktop";
      deviceCounts.set(devKey, (deviceCounts.get(devKey) ?? 0) + 1);

      const brKey = r.browser || "Other";
      browserCounts.set(brKey, (browserCounts.get(brKey) ?? 0) + 1);

      const bucketKey = range === "24h" ? r.created_at.slice(0, 13) : r.created_at.slice(0, 10);
      const b = buckets.get(bucketKey);
      if (b) {
        b.views++;
        b.visitors.add(r.visitor_hash);
        b.durationSum += dur;
      }
    }

    const totalSessions = sessionCounts.size;
    let singlePageSessions = 0;
    for (const count of sessionCounts.values()) {
      if (count === 1) singlePageSessions++;
    }
    const bounceRatePct =
      totalSessions > 0 ? Math.round((singlePageSessions / totalSessions) * 100) : 0;

    const topPages = Array.from(pageStats.entries())
      .map(([path, p]) => ({
        path,
        views: p.views,
        uniqueVisitors: p.visitors.size,
        avgDurationMs: p.views > 0 ? Math.round(p.totalDurationMs / p.views) : 0,
        totalDurationMs: p.totalDurationMs,
        sharePct: rangeViews > 0 ? Math.round((p.views / rangeViews) * 100) : 0,
      }))
      .sort((a, b) => b.views - a.views || b.totalDurationMs - a.totalDurationMs)
      .slice(0, 15);

    const topReferrers = Array.from(refStats.entries())
      .map(([referrer, rf]) => ({
        referrer,
        views: rf.views,
        visitors: rf.visitors.size,
        sharePct: rangeViews > 0 ? Math.round((rf.views / rangeViews) * 100) : 0,
      }))
      .sort((a, b) => b.views - a.views)
      .slice(0, 10);

    const devices = Array.from(deviceCounts.entries())
      .map(([device, views]) => ({
        device,
        views,
        sharePct: rangeViews > 0 ? Math.round((views / rangeViews) * 100) : 0,
      }))
      .sort((a, b) => b.views - a.views);

    const browsers = Array.from(browserCounts.entries())
      .map(([browser, views]) => ({
        browser,
        views,
        sharePct: rangeViews > 0 ? Math.round((views / rangeViews) * 100) : 0,
      }))
      .sort((a, b) => b.views - a.views);

    const series = Array.from(buckets.entries()).map(([key, b]) => ({
      key,
      label: b.label,
      views: b.views,
      visitors: b.visitors.size,
      avgDurationMs: b.views > 0 ? Math.round(b.durationSum / b.views) : 0,
    }));

    return NextResponse.json({
      range,
      trackingToken: asset.tracking_token,
      summary: {
        liveVisitors5m: liveSet.size,
        todayVisitors: todaySet.size,
        todayViews,
        weekVisitors: weekSet.size,
        weekViews,
        monthVisitors: monthSet.size,
        monthViews,
        rangeVisitors: rangeSet.size,
        rangeViews,
        avgDurationMs: rangeViews > 0 ? Math.round(rangeDurationSum / rangeViews) : 0,
        bounceRatePct,
      },
      series,
      topPages,
      topReferrers,
      devices,
      browsers,
    });
  } catch (error) {
    return errorResponse(error, "Failed to load website traffic analytics.");
  }
}
