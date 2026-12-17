import dns from "node:dns/promises";
import { NextResponse } from "next/server";
import { recordAuditLog } from "@/lib/audit";
import { requireAuthUser } from "@/lib/auth";
import { getDb } from "@/lib/db";
import { htmlContainsVerificationToken } from "@/lib/scanner";
import { errorResponse, HttpError } from "@/lib/security";
import { safeFetch } from "@/lib/ssrf";

export async function POST(
  _request: Request,
  context: { params: Promise<{ id: string }> }
) {
  try {
    const user = await requireAuthUser();
    if (user.role === "viewer") {
      throw new HttpError(403, "Forbidden", "FORBIDDEN");
    }

    const { id } = await context.params;
    const db = await getDb();
    const asset = await db
      .prepare("SELECT * FROM assets WHERE id = ? AND workspace_id = ?")
      .get<{
        id: string;
        base_url: string;
        hostname: string;
        verify_token: string;
        verified_at: string | null;
        verification_method: string | null;
      }>(id, user.workspaceId);

    if (!asset) {
      throw new HttpError(404, "Asset not found.", "NOT_FOUND");
    }

    if (asset.verified_at) {
      return NextResponse.json({
        verified: true,
        verifiedAt: asset.verified_at,
        method: asset.verification_method ?? "already_verified",
      });
    }

    let verifiedMethod: string | null = null;
    const targetOrigin = new URL(asset.base_url).origin;

    // 1. Check live SDK HTTP verification header (X-TraceWard-Verify) OR HTML <meta name="traceward-verification">
    try {
      const homeRes = await safeFetch(asset.base_url, {
        method: "GET",
        timeoutMs: 5000,
        maxBytes: 128 * 1024,
      });
      const headerToken =
        homeRes.headers.get("x-traceward-verify") ?? homeRes.headers.get("x-traceward-asset");
      if (headerToken && headerToken.includes(asset.verify_token)) {
        verifiedMethod = "api_key";
      } else if (htmlContainsVerificationToken(homeRes.bodyText, asset.verify_token)) {
        verifiedMethod = "html_meta";
      }
    } catch {
      // Ignore fetch/SSRF failures and continue checking DNS & .well-known
    }

    // 2. Check DNS TXT on _traceward.<hostname>, _sentinelguard.<hostname>, or <hostname>
    if (!verifiedMethod) {
      for (const host of [`_traceward.${asset.hostname}`, `_sentinelguard.${asset.hostname}`, asset.hostname]) {
        try {
          const records = await dns.resolveTxt(host);
          if (records.some((parts) => parts.join("").includes(asset.verify_token))) {
            verifiedMethod = "dns_txt";
            break;
          }
        } catch {
          // Ignore NXDOMAIN/lookup errors and try fallback
        }
      }
    }

    // 3. Check /.well-known/traceward-verify.txt (or legacy sentinelguard-verify.txt) via SSRF-safe fetch
    if (!verifiedMethod) {
      for (const verifyPath of ["/.well-known/traceward-verify.txt", "/.well-known/sentinelguard-verify.txt"]) {
        try {
          const res = await safeFetch(`${targetOrigin}${verifyPath}`, {
            method: "GET",
            timeoutMs: 5000,
            maxBytes: 4096,
          });
          if (res.status === 200 && res.bodyText.includes(asset.verify_token)) {
            verifiedMethod = "well_known_file";
            break;
          }
        } catch {
          // Ignore fetch/SSRF failures
        }
      }
    }

    if (!verifiedMethod) {
      return NextResponse.json(
        {
          verified: false,
          error: `Verification token '${asset.verify_token}' was not found yet via X-TraceWard-Verify header, <meta name="traceward-verification">, DNS TXT (_traceward.${asset.hostname}), or /.well-known/traceward-verify.txt.`,
        },
        { status: 422 }
      );
    }

    const verifiedAt = new Date().toISOString();
    await db
      .prepare(
        "UPDATE assets SET verified_at = ?, verification_method = ? WHERE id = ? AND workspace_id = ?"
      )
      .run(verifiedAt, verifiedMethod, asset.id, user.workspaceId);

    await recordAuditLog({
      actorUserId: user.id,
      actorEmail: user.email,
      action: "asset.verified",
      targetType: "asset",
      targetId: asset.id,
      metadata: { method: verifiedMethod, hostname: asset.hostname },
    });

    return NextResponse.json({ verified: true, verifiedAt, method: verifiedMethod });
  } catch (error) {
    return errorResponse(error, "Domain verification check failed.");
  }
}
