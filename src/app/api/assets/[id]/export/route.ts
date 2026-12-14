import { requireAuthUser } from "@/lib/auth";
import { getDb } from "@/lib/db";
import { errorResponse, HttpError } from "@/lib/security";

export async function GET(
  request: Request,
  context: { params: Promise<{ id: string }> }
) {
  try {
    const user = await requireAuthUser();
    const { id } = await context.params;
    const url = new URL(request.url);
    const format = url.searchParams.get("format") === "json" ? "json" : "markdown";

    const db = await getDb();
    const asset = await db
      .prepare("SELECT * FROM assets WHERE id = ? AND workspace_id = ?")
      .get<{
        id: string;
        name: string;
        asset_type: string;
        base_url: string;
        hostname: string;
        stack_type: string;
        verified_at: string | null;
        security_score: number;
        last_scan_at: string | null;
        scan_interval_hours: number;
        brute_force_threshold: number;
      }>(id, user.workspaceId);

    if (!asset) {
      throw new HttpError(404, "Asset not found.", "NOT_FOUND");
    }

    const [findings, incidents] = await Promise.all([
      db
        .prepare(
          "SELECT code, title, category, severity, status, evidence, last_seen_at FROM findings WHERE asset_id = ? AND workspace_id = ? ORDER BY severity, last_seen_at DESC"
        )
        .all<{
          code: string;
          title: string;
          category: string;
          severity: string;
          status: string;
          evidence: string;
          last_seen_at: string;
        }>(asset.id, user.workspaceId),
      db
        .prepare(
          "SELECT rule_code, title, severity, status, source_ip, summary, occurrence_count, notes, last_seen_at FROM incidents WHERE asset_id = ? AND workspace_id = ? ORDER BY last_seen_at DESC LIMIT 50"
        )
        .all<{
          rule_code: string;
          title: string;
          severity: string;
          status: string;
          source_ip: string | null;
          summary: string;
          occurrence_count: number;
          notes: string | null;
          last_seen_at: string;
        }>(asset.id, user.workspaceId),
    ]);

    const safeSlug = asset.name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "asset";

    if (format === "json") {
      const payload = {
        generatedAt: new Date().toISOString(),
        workspace: user.workspaceName,
        asset: {
          id: asset.id,
          name: asset.name,
          type: asset.asset_type,
          url: asset.base_url,
          stack: asset.stack_type,
          verified: Boolean(asset.verified_at),
          securityScore: asset.security_score,
          lastScanAt: asset.last_scan_at,
        },
        findings,
        incidents,
      };
      return new Response(JSON.stringify(payload, null, 2), {
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Content-Disposition": `attachment; filename="traceward-${safeSlug}-report.json"`,
        },
      });
    }

    const lines = [
      `# TraceWard Security Report — ${asset.name}`,
      "",
      `- **Generated:** ${new Date().toISOString()}`,
      `- **Workspace:** ${user.workspaceName}`,
      `- **URL:** ${asset.base_url}`,
      `- **Stack:** ${asset.stack_type}`,
      `- **Domain Verified:** ${asset.verified_at ? "Yes" : "No"}`,
      `- **Security Score:** ${asset.security_score} / 100`,
      `- **Last Scan:** ${asset.last_scan_at ?? "Never"}`,
      "",
      `## Posture Findings (${findings.length})`,
      "",
      ...(findings.length === 0
        ? ["_No posture findings recorded._"]
        : findings.map(
            (f) =>
              `- **[${f.severity.toUpperCase()}] (${f.status}) ${f.title}** — ${f.category}\n  - Evidence: ${f.evidence}`
          )),
      "",
      `## Live Threat Incidents (${incidents.length})`,
      "",
      ...(incidents.length === 0
        ? ["_No incidents recorded._"]
        : incidents.map(
            (inc) =>
              `- **[${inc.severity.toUpperCase()}] (${inc.status}) ${inc.title}** (×${inc.occurrence_count})\n  - Summary: ${inc.summary}${inc.notes ? `\n  - Notes: ${inc.notes}` : ""}`
          )),
      "",
    ];

    return new Response(lines.join("\n"), {
      headers: {
        "Content-Type": "text/markdown; charset=utf-8",
        "Content-Disposition": `attachment; filename="traceward-${safeSlug}-report.md"`,
      },
    });
  } catch (error) {
    return errorResponse(error, "Failed to export security report.");
  }
}
