import crypto from "node:crypto";
import { NextResponse } from "next/server";
import { z } from "zod";
import { requireAuthUser } from "@/lib/auth";
import { getDb, withTransaction } from "@/lib/db";
import { ensureBackgroundScheduler } from "@/lib/scheduler";
import { generateApiKey, generateTrackingToken, errorResponse, HttpError, newId } from "@/lib/security";
import { assertSafePublicUrl } from "@/lib/ssrf";

const CreateAssetSchema = z.object({
  name: z.string().trim().min(2, "Asset name must be at least 2 characters.").max(80),
  assetType: z.enum(["website", "api"]).default("website"),
  baseUrl: z.string().trim().min(3).max(300),
  stackType: z
    .enum(["Next.js", "Express", "Nginx", "WordPress", "Cloudflare", "Generic"])
    .default("Generic"),
  webhookUrl: z.string().trim().max(300).optional().or(z.literal("")),
});

function normalizeBaseUrl(raw: string): URL {
  const trimmed = raw.trim();
  const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch {
    throw new HttpError(400, "Please provide a valid URL (e.g. https://example.com).");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new HttpError(400, "Only http:// and https:// URLs are supported.");
  }
  if (parsed.username || parsed.password) {
    throw new HttpError(400, "URLs cannot contain embedded credentials.");
  }
  if (!parsed.hostname) {
    throw new HttpError(400, "URL must include a hostname.");
  }
  return parsed;
}

export async function GET() {
  try {
    const user = await requireAuthUser();
    ensureBackgroundScheduler();
    const db = await getDb();

    const assets = await db
      .prepare(
        `SELECT a.*,
          (SELECT COUNT(*) FROM findings f WHERE f.asset_id = a.id AND f.status = 'open') AS open_findings,
          (SELECT COUNT(*) FROM incidents i WHERE i.asset_id = a.id AND i.status IN ('open', 'investigating')) AS open_incidents,
          (SELECT COUNT(*) FROM security_events e WHERE e.asset_id = a.id) AS total_events
         FROM assets a
         WHERE a.workspace_id = ?
         ORDER BY a.created_at DESC`
      )
      .all(user.workspaceId);

    return NextResponse.json({ assets });
  } catch (error) {
    return errorResponse(error, "Failed to load assets.");
  }
}

export async function POST(request: Request) {
  try {
    const user = await requireAuthUser();
    if (user.role === "viewer") {
      throw new HttpError(403, "Viewers cannot add assets.", "FORBIDDEN");
    }

    const body = await request.json().catch(() => null);
    const parsed = CreateAssetSchema.safeParse(body);
    if (!parsed.success) {
      throw new HttpError(400, parsed.error.issues[0]?.message ?? "Invalid asset payload.");
    }

    const parsedUrl = normalizeBaseUrl(parsed.data.baseUrl);
    const webhookUrl = parsed.data.webhookUrl?.trim() || null;
    if (webhookUrl) {
      try {
        await assertSafePublicUrl(webhookUrl);
      } catch (err) {
        throw new HttpError(
          400,
          err instanceof Error ? `Invalid webhook URL: ${err.message}` : "Invalid webhook URL."
        );
      }
    }

    const db = await getDb();
    const nowIso = new Date().toISOString();
    const assetId = newId("ast");
    const verifyToken = `tw-verify-${crypto.randomBytes(12).toString("hex")}`;
    const trackingToken = generateTrackingToken();
    const webhookSecret = `whsec_${crypto.randomBytes(20).toString("hex")}`;
    const { rawKey, keyPrefix, keyHash } = generateApiKey();
    const keyId = newId("key");

    await withTransaction(async (tx) => {
      await tx
        .prepare(
          `INSERT INTO assets
           (id, workspace_id, name, asset_type, base_url, hostname, stack_type, verify_token, tracking_token, security_score, webhook_url, webhook_secret, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 100, ?, ?, ?)`
        )
        .run(
          assetId,
          user.workspaceId,
          parsed.data.name,
          parsed.data.assetType,
          parsedUrl.origin + (parsedUrl.pathname === "/" ? "" : parsedUrl.pathname),
          parsedUrl.hostname.toLowerCase(),
          parsed.data.stackType,
          verifyToken,
          trackingToken,
          webhookUrl,
          webhookSecret,
          nowIso
        );

      await tx
        .prepare(
          `INSERT INTO api_keys (id, asset_id, workspace_id, name, key_prefix, key_hash, created_at)
           VALUES (?, ?, ?, 'Default Ingestion Key', ?, ?, ?)`
        )
        .run(keyId, assetId, user.workspaceId, keyPrefix, keyHash, nowIso);
    });

    const asset = await db.prepare("SELECT * FROM assets WHERE id = ?").get(assetId);
    return NextResponse.json(
      {
        asset,
        initialApiKey: {
          id: keyId,
          name: "Default Ingestion Key",
          keyPrefix,
          rawKey,
        },
      },
      { status: 201 }
    );
  } catch (error) {
    return errorResponse(error, "Failed to create asset.");
  }
}
