import { NextResponse } from "next/server";
import { z } from "zod";
import { checkSlidingWindow, getClientIpFromHeaders } from "@/lib/rate-limit";
import { runPassiveAudit } from "@/lib/scanner";
import { assertSameOrigin, errorResponse, HttpError } from "@/lib/security";

const PublicScanSchema = z.object({
  url: z.string().trim().min(3).max(300),
});

const SEVERITY_ORDER: Record<string, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

function normalizePublicUrl(raw: string): string {
  const trimmed = raw.trim();
  const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  let parsed: URL;
  try {
    parsed = new URL(withScheme);
  } catch {
    throw new HttpError(400, "Enter a valid website URL (for example https://example.com).");
  }
  if (!parsed.hostname || !parsed.hostname.includes(".")) {
    throw new HttpError(400, "Enter a valid public domain name.");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new HttpError(400, "Only http:// and https:// URLs are supported.");
  }
  return parsed.toString();
}

export async function POST(request: Request) {
  try {
    assertSameOrigin(request);
    const body = await request.json().catch(() => null);
    const parsed = PublicScanSchema.safeParse(body);
    if (!parsed.success) {
      throw new HttpError(400, "Please enter a valid website URL to scan.");
    }

    const normalizedUrl = normalizePublicUrl(parsed.data.url);
    const ip = getClientIpFromHeaders(request.headers);
    const limit = checkSlidingWindow(`pubscan:${ip}`, 3, 60 * 60 * 1000);
    if (!limit.allowed) {
      throw new HttpError(
        429,
        "You used all 3 free quick scans for this hour. Create a free workspace to unlock unlimited scans, copy-paste Fix Guides, and live threat monitoring.",
        "PUBLIC_SCAN_LIMIT"
      );
    }

    try {
      const result = await runPassiveAudit(normalizedUrl);
      const sorted = [...result.findings].sort(
        (a, b) => (SEVERITY_ORDER[b.severity] ?? 0) - (SEVERITY_ORDER[a.severity] ?? 0)
      );
      const topFindings = sorted.slice(0, 3).map((f) => ({
        title: f.title,
        category: f.category,
        severity: f.severity,
        evidence: f.evidence,
      }));

      return NextResponse.json({
        grade: result.grade,
        score: result.score,
        hostname: result.hostname,
        finalUrl: result.finalUrl,
        responseMs: result.responseMs,
        sslDaysRemaining: result.sslDaysRemaining,
        remainingScans: limit.remaining,
        totalIssues: sorted.length,
        lockedCount: Math.max(0, sorted.length - topFindings.length),
        topFindings,
        dns: result.checksSummary.dns ?? null,
      });
    } catch (err) {
      if (err instanceof HttpError) throw err;
      const msg = err instanceof Error ? err.message : "Could not reach target URL.";
      throw new HttpError(422, msg, "SCAN_FAILED");
    }
  } catch (error) {
    return errorResponse(error, "Quick security scan failed.");
  }
}
