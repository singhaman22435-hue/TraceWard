import { getDb } from "@/lib/db";
import { scoreToGrade } from "@/lib/scanner";

function escapeXml(str: string): string {
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export async function GET(
  _request: Request,
  context: { params: Promise<{ assetId: string }> }
) {
  const { assetId } = await context.params;
  const db = await getDb();

  const asset = await db
    .prepare(
      "SELECT security_score, verified_at, badge_enabled FROM assets WHERE id = ? AND badge_enabled = 1 LIMIT 1"
    )
    .get<{
      security_score: number;
      verified_at: string | null;
      badge_enabled: number;
    }>(assetId);

  if (!asset) {
    const disabledSvg = `<svg xmlns="http://www.w3.org/2000/svg" width="176" height="28" role="img" aria-label="TraceWard badge unavailable">
  <rect width="176" height="28" rx="6" fill="#0f172a"/>
  <rect x="0.5" y="0.5" width="175" height="27" rx="5.5" fill="none" stroke="#334155"/>
  <text x="88" y="18" fill="#94a3b8" font-family="ui-sans-serif, system-ui, sans-serif" font-size="11" font-weight="600" text-anchor="middle">TraceWard · Private</text>
</svg>`;
    return new Response(disabledSvg, {
      status: 404,
      headers: {
        "Content-Type": "image/svg+xml; charset=utf-8",
        "Cache-Control": "no-store",
      },
    });
  }

  const score = Math.max(0, Math.min(100, Number(asset.security_score ?? 0)));
  const grade = scoreToGrade(score);
  const accent = score >= 85 ? "#10b981" : score >= 60 ? "#f59e0b" : "#f43f5e";
  const rightText = escapeXml(
    `${grade} · ${score}/100${asset.verified_at ? " ✓" : ""}`
  );
  const width = asset.verified_at ? 210 : 196;

  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="28" role="img" aria-label="TraceWard Security Score ${score} out of 100">
  <rect width="${width}" height="28" rx="6" fill="#0b1120"/>
  <rect x="0.5" y="0.5" width="${width - 1}" height="27" rx="5.5" fill="none" stroke="#1e293b"/>
  <path d="M16 7l-6 2.5v4.3c0 3.7 2.5 7 6 8.2 3.5-1.2 6-4.5 6-8.2V9.5L16 7z" fill="#2563eb"/>
  <path d="M12.3 14.3h2.1l1-2.5 1.4 4.5 1-2h1.9" fill="none" stroke="#ffffff" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/>
  <text x="28" y="18" fill="#f8fafc" font-family="ui-sans-serif, system-ui, sans-serif" font-size="11.5" font-weight="700">TraceWard</text>
  <line x1="96" y1="6" x2="96" y2="22" stroke="#1e293b"/>
  <circle cx="107" cy="14" r="3.5" fill="${accent}"/>
  <text x="116" y="18" fill="${accent}" font-family="ui-monospace, SFMono-Regular, monospace" font-size="11.5" font-weight="700">${rightText}</text>
</svg>`;

  return new Response(svg, {
    headers: {
      "Content-Type": "image/svg+xml; charset=utf-8",
      "Cache-Control": "public, max-age=300",
    },
  });
}
