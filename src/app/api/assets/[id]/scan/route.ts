import { NextResponse } from "next/server";
import { requireAuthUser } from "@/lib/auth";
import { checkSlidingWindow } from "@/lib/rate-limit";
import { runExternalScan } from "@/lib/scanner";
import { errorResponse, HttpError } from "@/lib/security";

export async function POST(
  _request: Request,
  context: { params: Promise<{ id: string }> }
) {
  try {
    const user = await requireAuthUser();
    if (user.role === "viewer") {
      throw new HttpError(403, "Viewers cannot trigger scans.", "FORBIDDEN");
    }

    const limit = checkSlidingWindow(`scan:${user.workspaceId}`, 10, 5 * 60 * 1000);
    if (!limit.allowed) {
      throw new HttpError(
        429,
        "Scan rate limit reached (max 10 scans per 5 minutes). Please wait shortly.",
        "RATE_LIMITED"
      );
    }

    const { id } = await context.params;
    try {
      const result = await runExternalScan(id, user.workspaceId);
      return NextResponse.json(result);
    } catch (err) {
      const message = err instanceof Error ? err.message : "Scan failed.";
      if (message === "Asset not found.") {
        throw new HttpError(404, message, "NOT_FOUND");
      }
      if (message.startsWith("VERIFICATION_REQUIRED:")) {
        throw new HttpError(
          403,
          message.slice("VERIFICATION_REQUIRED:".length).trim(),
          "VERIFICATION_REQUIRED"
        );
      }
      throw new HttpError(422, message, "SCAN_FAILED");
    }
  } catch (error) {
    return errorResponse(error, "Failed to execute security scan.");
  }
}
