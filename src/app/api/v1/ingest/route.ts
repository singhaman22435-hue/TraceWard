import { NextResponse } from "next/server";
import { z } from "zod";
import { assertIpNotBlocked } from "@/lib/audit";
import { getDb } from "@/lib/db";
import { IngestEventSchema, processIngestedEvents } from "@/lib/detection";
import { checkSlidingWindow, getClientIpFromHeaders } from "@/lib/rate-limit";
import { htmlContainsVerificationToken } from "@/lib/scanner";
import { errorResponse, HttpError, sha256Hex } from "@/lib/security";
import { safeFetch } from "@/lib/ssrf";

const MAX_BODY_BYTES = 64 * 1024; // 64 KB hard limit

const BatchSchema = z.object({
  events: z.array(IngestEventSchema).min(1).max(50),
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

    const ipPreLimit = checkSlidingWindow(`ingest:ip:${ip}`, 600, 60 * 1000);
    if (!ipPreLimit.allowed) {
      throw new HttpError(429, "IP ingestion rate limit exceeded.", "RATE_LIMITED");
    }

    const rawKey = extractApiKey(request.headers);
    if (
      !rawKey ||
      (!rawKey.startsWith("tw_live_") && !rawKey.startsWith("sg_live_")) ||
      rawKey.length > 128
    ) {
      throw new HttpError(401, "Valid API key required (x-api-key: tw_live_... header).", "INVALID_API_KEY");
    }

    const keyHash = sha256Hex(rawKey);
    const db = await getDb();

    const keyRow = await db
      .prepare(
        `SELECT k.id AS key_id, k.asset_id, k.workspace_id, a.name AS asset_name, a.base_url,
                a.verify_token, a.verified_at, a.webhook_url, a.webhook_secret, a.brute_force_threshold
         FROM api_keys k
         JOIN assets a ON a.id = k.asset_id
         WHERE k.key_hash = ? AND k.revoked_at IS NULL
         LIMIT 1`
      )
      .get<{
        key_id: string;
        asset_id: string;
        workspace_id: string;
        asset_name: string;
        base_url: string;
        verify_token: string;
        verified_at: string | null;
        webhook_url: string | null;
        webhook_secret: string | null;
        brute_force_threshold: number;
      }>(keyHash);

    if (!keyRow) {
      throw new HttpError(401, "Invalid or revoked API key.", "INVALID_API_KEY");
    }

    const limit = checkSlidingWindow(`ingest:${keyRow.key_id}`, 120, 60 * 1000);
    if (!limit.allowed) {
      throw new HttpError(
        429,
        "Ingestion rate limit exceeded (120 requests/min per key).",
        "RATE_LIMITED"
      );
    }

    const contentLengthHeader = request.headers.get("content-length");
    if (contentLengthHeader && Number(contentLengthHeader) > MAX_BODY_BYTES) {
      throw new HttpError(413, "Payload exceeds 64 KB limit.", "PAYLOAD_TOO_LARGE");
    }

    const rawText = await request.text();
    if (Buffer.byteLength(rawText, "utf8") > MAX_BODY_BYTES) {
      throw new HttpError(413, "Payload exceeds 64 KB limit.", "PAYLOAD_TOO_LARGE");
    }

    let json: unknown;
    try {
      json = JSON.parse(rawText);
    } catch {
      throw new HttpError(400, "Malformed JSON payload.", "INVALID_JSON");
    }

    let events;
    if (json && typeof json === "object" && "events" in json) {
      const batch = BatchSchema.safeParse(json);
      if (!batch.success) {
        throw new HttpError(400, batch.error.issues[0]?.message ?? "Invalid batch event payload.");
      }
      events = batch.data.events;
    } else {
      const single = IngestEventSchema.safeParse(json);
      if (!single.success) {
        throw new HttpError(400, single.error.issues[0]?.message ?? "Invalid event payload.");
      }
      events = [single.data];
    }

    const normalizedEvents = events.map((ev) => ({
      ...ev,
      sourceIp: ev.sourceIp || ip,
    }));

    const nowIso = new Date().toISOString();
    await db.prepare("UPDATE api_keys SET last_used_at = ? WHERE id = ?").run(nowIso, keyRow.key_id);
    await db.prepare("UPDATE assets SET sdk_connected_at = ? WHERE id = ?").run(nowIso, keyRow.asset_id);

    // If asset isn't verified yet and receives sdk.connected, auto-verify against live domain X-TraceWard-Verify header or meta tag
    let autoVerified = false;
    if (!keyRow.verified_at && normalizedEvents.some((ev) => ev.eventType === "sdk.connected")) {
      try {
        const res = await safeFetch(keyRow.base_url, {
          method: "GET",
          timeoutMs: 4000,
          maxBytes: 96 * 1024,
        });
        const hdr = res.headers.get("x-traceward-verify") ?? res.headers.get("x-traceward-asset");
        if (
          (hdr && hdr.includes(keyRow.verify_token)) ||
          htmlContainsVerificationToken(res.bodyText, keyRow.verify_token)
        ) {
          await db
            .prepare(
              "UPDATE assets SET verified_at = ?, verification_method = 'api_key' WHERE id = ? AND verified_at IS NULL"
            )
            .run(nowIso, keyRow.asset_id);
          autoVerified = true;
        }
      } catch {
        // Non-fatal: owner can still verify via dashboard button or DNS TXT
      }
    }

    const result = await processIngestedEvents({
      assetId: keyRow.asset_id,
      workspaceId: keyRow.workspace_id,
      assetName: keyRow.asset_name,
      webhookUrl: keyRow.webhook_url,
      webhookSecret: keyRow.webhook_secret,
      bruteForceThreshold: keyRow.brute_force_threshold ?? 5,
      events: normalizedEvents,
    });

    return NextResponse.json({ ok: true, autoVerified, ...result }, { status: 202 });
  } catch (error) {
    return errorResponse(error, "Failed to process ingested events.");
  }
}
