import { NextResponse } from "next/server";
import { z } from "zod";
import { assertIpNotBlocked } from "@/lib/audit";
import { getDb } from "@/lib/db";
import { checkSlidingWindow, getClientIpFromHeaders } from "@/lib/rate-limit";
import { errorResponse, HttpError, sha256Hex, truncateStr } from "@/lib/security";

const MAX_BODY_BYTES = 8 * 1024;
const MAX_SINGLE_PAGE_MS = 30 * 60 * 1000;
const BOT_UA_RE = /(googlebot|bingbot|yandexbot|baiduspider|duckduckbot|slurp|ahrefsbot|semrushbot)/i;

const TrackPayloadSchema = z.object({
  key: z.string().trim().min(10).max(80),
  visitId: z.string().trim().min(6).max(80),
  sessionId: z.string().trim().min(6).max(80),
  action: z.enum(["enter", "heartbeat", "leave"]).default("enter"),
  path: z.string().trim().min(1).max(300),
  referrer: z.string().trim().max(400).optional().nullable(),
  durationMs: z.number().finite().min(0).max(MAX_SINGLE_PAGE_MS).optional(),
});

function corsHeaders(originHeader: string | null) {
  return {
    "Access-Control-Allow-Origin": originHeader || "*",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "content-type",
    "Vary": "Origin",
  };
}

function normalizePath(raw: string): string {
  const withoutHash = raw.split("#")[0] || "/";
  const withoutQuery = withoutHash.split("?")[0] || "/";
  return withoutQuery.startsWith("/") ? withoutQuery.slice(0, 200) : `/${withoutQuery.slice(0, 199)}`;
}

function normalizeReferrer(raw: string | null | undefined, assetHost: string): string {
  if (!raw || !raw.trim()) return "Direct";
  try {
    const parsed = new URL(raw);
    const host = parsed.hostname.toLowerCase().replace(/^www\./, "");
    const cleanAsset = assetHost.toLowerCase().replace(/^www\./, "");
    if (!host || host === cleanAsset) return "Direct";
    return host.slice(0, 100);
  } catch {
    return "Direct";
  }
}

function detectDeviceAndBrowser(ua: string): { deviceType: "desktop" | "mobile" | "tablet"; browser: string } {
  const lower = ua.toLowerCase();
  let deviceType: "desktop" | "mobile" | "tablet" = "desktop";
  if (/ipad|tablet|playbook|silk/.test(lower) || (/android/.test(lower) && !/mobile/.test(lower))) {
    deviceType = "tablet";
  } else if (/mobi|iphone|ipod|android|blackberry|opera mini/.test(lower)) {
    deviceType = "mobile";
  }

  let browser = "Other";
  if (/edg\//i.test(ua)) browser = "Edge";
  else if (/opr\//i.test(ua)) browser = "Opera";
  else if (/chrome\//i.test(ua) && !/edg\//i.test(ua)) browser = "Chrome";
  else if (/firefox\//i.test(ua)) browser = "Firefox";
  else if (/safari\//i.test(ua) && !/chrome\//i.test(ua)) browser = "Safari";

  return { deviceType, browser };
}

function originMatchesAsset(originHeader: string | null, assetHostname: string): boolean {
  if (!originHeader) return true;
  try {
    const originHost = new URL(originHeader).hostname.toLowerCase().replace(/^www\./, "");
    const expected = assetHostname.toLowerCase().replace(/^www\./, "");
    return originHost === expected || originHost.endsWith(`.${expected}`);
  } catch {
    return false;
  }
}

export async function OPTIONS(request: Request) {
  return new NextResponse(null, {
    status: 204,
    headers: corsHeaders(request.headers.get("origin")),
  });
}

export async function POST(request: Request) {
  const originHeader = request.headers.get("origin");
  const replyHeaders = corsHeaders(originHeader);

  try {
    const ip = getClientIpFromHeaders(request.headers);
    await assertIpNotBlocked(ip);

    const limit = checkSlidingWindow(`track:ip:${ip}`, 300, 60 * 1000);
    if (!limit.allowed) {
      throw new HttpError(429, "Analytics rate limit exceeded.", "RATE_LIMITED");
    }

    const ua = request.headers.get("user-agent") ?? "";
    if (BOT_UA_RE.test(ua)) {
      return NextResponse.json({ ok: true, ignored: "bot" }, { status: 202, headers: replyHeaders });
    }

    const contentLengthHeader = request.headers.get("content-length");
    if (contentLengthHeader && Number(contentLengthHeader) > MAX_BODY_BYTES) {
      throw new HttpError(413, "Tracking payload exceeds 8 KB.", "PAYLOAD_TOO_LARGE");
    }

    const rawText = await request.text();
    if (Buffer.byteLength(rawText, "utf8") > MAX_BODY_BYTES) {
      throw new HttpError(413, "Tracking payload exceeds 8 KB.", "PAYLOAD_TOO_LARGE");
    }

    let json: unknown;
    try {
      json = JSON.parse(rawText);
    } catch {
      throw new HttpError(400, "Malformed JSON payload.", "INVALID_JSON");
    }

    const parsed = TrackPayloadSchema.safeParse(json);
    if (!parsed.success) {
      throw new HttpError(400, parsed.error.issues[0]?.message ?? "Invalid tracking payload.");
    }

    const { key, visitId, sessionId, action, path, referrer, durationMs } = parsed.data;
    if (!key.startsWith("tw_trk_")) {
      throw new HttpError(401, "Invalid tracking key format.", "INVALID_TRACKING_KEY");
    }

    const db = await getDb();
    const asset = await db
      .prepare("SELECT id, workspace_id, hostname FROM assets WHERE tracking_token = ? LIMIT 1")
      .get<{ id: string; workspace_id: string; hostname: string }>(key);

    if (!asset) {
      throw new HttpError(401, "Unknown tracking key.", "INVALID_TRACKING_KEY");
    }

    // Allow self-origin previews (request host === origin host) or matched asset domain
    const reqHost = (request.headers.get("x-forwarded-host") || request.headers.get("host") || "")
      .split(":")[0]
      .toLowerCase();
    const originHostOnly = (() => {
      try {
        return originHeader ? new URL(originHeader).hostname.toLowerCase() : "";
      } catch {
        return "";
      }
    })();

    if (
      originHeader &&
      originHostOnly !== reqHost &&
      !originMatchesAsset(originHeader, asset.hostname)
    ) {
      throw new HttpError(403, "Tracking origin mismatch for this site.", "ORIGIN_MISMATCH");
    }

    const nowIso = new Date().toISOString();
    const utcDay = nowIso.slice(0, 10);
    const visitorHash = sha256Hex(`${asset.id}:${utcDay}:${ip}:${ua}`).slice(0, 24);
    const scopedVisitId = `vis_${sha256Hex(`${asset.id}:${visitId}`).slice(0, 28)}`;
    const cleanDuration = Math.max(0, Math.min(MAX_SINGLE_PAGE_MS, Math.round(durationMs ?? 0)));

    if (action === "enter") {
      const existingVisit = await db
        .prepare("SELECT id FROM page_visits WHERE id = ? LIMIT 1")
        .get(scopedVisitId);

      if (!existingVisit) {
        const cleanPath = normalizePath(path);
        const cleanRef = normalizeReferrer(referrer, asset.hostname);
        const { deviceType, browser } = detectDeviceAndBrowser(ua);
        const scopedSession = sha256Hex(`${asset.id}:${sessionId}`).slice(0, 24);

        const priorSessionHit = await db
          .prepare("SELECT id FROM page_visits WHERE asset_id = ? AND session_id = ? LIMIT 1")
          .get(asset.id, scopedSession);
        const isEntry = priorSessionHit ? 0 : 1;

        await db
          .prepare(
            `INSERT INTO page_visits
             (id, asset_id, workspace_id, visitor_hash, session_id, path, referrer, device_type, browser, duration_ms, is_entry, created_at, updated_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          )
          .run(
            scopedVisitId,
            asset.id,
            asset.workspace_id,
            visitorHash,
            scopedSession,
            truncateStr(cleanPath, 200),
            truncateStr(cleanRef, 100),
            deviceType,
            browser,
            cleanDuration,
            isEntry,
            nowIso,
            nowIso
          );
      }
    } else if (cleanDuration > 0) {
      await db
        .prepare(
          `UPDATE page_visits
           SET duration_ms = ?, updated_at = ?
           WHERE id = ? AND asset_id = ? AND duration_ms < ?`
        )
        .run(cleanDuration, nowIso, scopedVisitId, asset.id, cleanDuration);
    }

    return NextResponse.json({ ok: true }, { status: 202, headers: replyHeaders });
  } catch (error) {
    const res = errorResponse(error, "Tracking event rejected.");
    for (const [k, v] of Object.entries(replyHeaders)) {
      res.headers.set(k, v);
    }
    return res;
  }
}
