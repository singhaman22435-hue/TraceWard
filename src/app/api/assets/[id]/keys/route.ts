import { NextResponse } from "next/server";
import { z } from "zod";
import { recordAuditLog } from "@/lib/audit";
import { requireAuthUser } from "@/lib/auth";
import { getDb } from "@/lib/db";
import { getClientIpFromHeaders } from "@/lib/rate-limit";
import { assertSameOrigin, errorResponse, generateApiKey, HttpError, newId } from "@/lib/security";

const CreateKeySchema = z.object({
  name: z.string().trim().min(2).max(60),
});

const RevokeKeySchema = z.object({
  keyId: z.string().trim().min(1),
});

export async function POST(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  try {
    assertSameOrigin(request);
    const user = await requireAuthUser();
    if (user.role === "viewer") {
      throw new HttpError(403, "Viewers cannot create API keys.", "FORBIDDEN");
    }

    const { id: assetId } = await context.params;
    const db = await getDb();
    const asset = await db
      .prepare("SELECT id FROM assets WHERE id = ? AND workspace_id = ?")
      .get(assetId, user.workspaceId);

    if (!asset) {
      throw new HttpError(404, "Asset not found.", "NOT_FOUND");
    }

    const body = await request.json().catch(() => null);
    const parsed = CreateKeySchema.safeParse(body);
    if (!parsed.success) {
      throw new HttpError(400, "Key name (2-60 chars) is required.");
    }

    const keyId = newId("key");
    const { rawKey, keyPrefix, keyHash } = generateApiKey();
    const nowIso = new Date().toISOString();

    await db
      .prepare(
        `INSERT INTO api_keys (id, asset_id, workspace_id, name, key_prefix, key_hash, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
      .run(keyId, assetId, user.workspaceId, parsed.data.name, keyPrefix, keyHash, nowIso);

    await recordAuditLog({
      actorUserId: user.id,
      actorEmail: user.email,
      action: "api_key.created",
      targetType: "api_key",
      targetId: keyId,
      ipAddress: getClientIpFromHeaders(request.headers),
      metadata: { assetId, keyPrefix },
    });

    return NextResponse.json(
      {
        apiKey: {
          id: keyId,
          name: parsed.data.name,
          key_prefix: keyPrefix,
          rawKey,
          created_at: nowIso,
        },
      },
      { status: 201 }
    );
  } catch (error) {
    return errorResponse(error, "Failed to create API key.");
  }
}

export async function DELETE(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  try {
    assertSameOrigin(request);
    const user = await requireAuthUser();
    if (user.role === "viewer") {
      throw new HttpError(403, "Viewers cannot revoke API keys.", "FORBIDDEN");
    }

    const { id: assetId } = await context.params;
    const body = await request.json().catch(() => null);
    const parsed = RevokeKeySchema.safeParse(body);
    if (!parsed.success) {
      throw new HttpError(400, "keyId is required.");
    }

    const db = await getDb();
    const nowIso = new Date().toISOString();
    const res = await db
      .prepare(
        "UPDATE api_keys SET revoked_at = ? WHERE id = ? AND asset_id = ? AND workspace_id = ? AND revoked_at IS NULL"
      )
      .run(nowIso, parsed.data.keyId, assetId, user.workspaceId);

    if (res.changes === 0) {
      throw new HttpError(404, "Active API key not found.", "NOT_FOUND");
    }

    await recordAuditLog({
      actorUserId: user.id,
      actorEmail: user.email,
      action: "api_key.revoked",
      targetType: "api_key",
      targetId: parsed.data.keyId,
      ipAddress: getClientIpFromHeaders(request.headers),
      metadata: { assetId },
    });

    return NextResponse.json({ ok: true, revokedAt: nowIso });
  } catch (error) {
    return errorResponse(error, "Failed to revoke API key.");
  }
}
