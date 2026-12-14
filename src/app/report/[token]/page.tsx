import Link from "next/link";
import { notFound } from "next/navigation";
import { getDb } from "@/lib/db";
import { scoreToGrade } from "@/lib/scanner";
import { BrandLogo } from "@/components/BrandLogo";

export const dynamic = "force-dynamic";

export default async function PublicReportPage({
  params,
}: {
  params: Promise<{ token: string }>;
}) {
  const { token } = await params;
  if (!token || !token.startsWith("rep_")) {
    notFound();
  }

  const db = await getDb();
  const asset = await db
    .prepare(
      `SELECT id, name, hostname, base_url, stack_type, verified_at, security_score,
              last_scan_at, last_latency_ms, ssl_days_remaining
       FROM assets
       WHERE public_report_token = ?
       LIMIT 1`
    )
    .get<{
      id: string;
      name: string;
      hostname: string;
      base_url: string;
      stack_type: string;
      verified_at: string | null;
      security_score: number;
      last_scan_at: string | null;
      last_latency_ms: number | null;
      ssl_days_remaining: number | null;
    }>(token);

  if (!asset) {
    notFound();
  }

  const findings = await db
    .prepare(
      `SELECT category, severity, status, title, last_seen_at
       FROM findings
       WHERE asset_id = ?
       ORDER BY CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END`
    )
    .all<{
      category: string;
      severity: string;
      status: string;
      title: string;
      last_seen_at: string;
    }>(asset.id);

  const openFindings = findings.filter((f) => f.status === "open");
  const resolvedCount = findings.filter((f) => f.status === "resolved").length;
  const grade = scoreToGrade(asset.security_score);

  const scoreTone =
    asset.security_score >= 85
      ? "text-emerald-400 border-emerald-500/40 bg-emerald-500/10"
      : asset.security_score >= 60
        ? "text-amber-300 border-amber-500/40 bg-amber-500/10"
        : "text-rose-400 border-rose-500/40 bg-rose-500/10";

  return (
    <div className="min-h-screen bg-[#070b14] sg-grid-bg text-slate-100 p-6 sm:p-10">
      <div className="max-w-4xl mx-auto space-y-6">
        <header className="flex flex-wrap items-center justify-between gap-4 border-b border-white/[0.08] pb-5">
          <Link href="/" className="flex items-center gap-2.5 text-white hover:opacity-90">
            <BrandLogo size={32} />
            <div>
              <div className="text-sm font-bold tracking-tight">TraceWard</div>
              <div className="text-[11px] text-slate-400">Verified Security Scorecard</div>
            </div>
          </Link>
          <Link
            href="/"
            className="px-3.5 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-xs font-semibold text-white"
          >
            Monitor Your Site Free →
          </Link>
        </header>

        <section className="rounded-2xl border border-slate-400/20 bg-[#0d1322] p-6 sm:p-8 flex flex-col sm:flex-row sm:items-center justify-between gap-6">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="text-2xl font-bold text-white">{asset.name}</h1>
              <span className="px-2 py-0.5 rounded bg-blue-500/15 border border-blue-500/30 text-xs font-mono text-sky-300">
                {asset.stack_type}
              </span>
              {asset.verified_at && (
                <span className="px-2 py-0.5 rounded bg-emerald-500/15 border border-emerald-500/30 text-xs text-emerald-300 font-medium">
                  Domain Verified
                </span>
              )}
            </div>
            <div className="text-sm font-mono text-slate-300">{asset.base_url}</div>
            <div className="text-xs text-slate-400">
              Last audited:{" "}
              {asset.last_scan_at ? new Date(asset.last_scan_at).toLocaleString() : "Pending"}
            </div>
          </div>

          <div className={`rounded-xl border px-6 py-4 text-center shrink-0 ${scoreTone}`}>
            <div className="text-xs uppercase tracking-wider font-semibold opacity-80">
              Security Grade
            </div>
            <div className="text-4xl font-extrabold mt-1">
              {grade}{" "}
              <span className="text-lg font-mono font-semibold opacity-90">
                ({asset.security_score}/100)
              </span>
            </div>
          </div>
        </section>

        <section className="grid grid-cols-2 sm:grid-cols-4 gap-3.5">
          <div className="rounded-xl border border-slate-400/15 bg-[#0d1322] p-4">
            <div className="text-[11px] uppercase tracking-wider text-slate-400">SSL Expiry</div>
            <div className="text-lg font-bold text-white mt-1">
              {typeof asset.ssl_days_remaining === "number"
                ? `${asset.ssl_days_remaining} days left`
                : "Checked"}
            </div>
          </div>
          <div className="rounded-xl border border-slate-400/15 bg-[#0d1322] p-4">
            <div className="text-[11px] uppercase tracking-wider text-slate-400">Response Latency</div>
            <div className="text-lg font-bold text-sky-300 mt-1">
              {typeof asset.last_latency_ms === "number" ? `${asset.last_latency_ms} ms` : "—"}
            </div>
          </div>
          <div className="rounded-xl border border-slate-400/15 bg-[#0d1322] p-4">
            <div className="text-[11px] uppercase tracking-wider text-slate-400">Open Posture Issues</div>
            <div className="text-lg font-bold text-amber-300 mt-1">{openFindings.length}</div>
          </div>
          <div className="rounded-xl border border-slate-400/15 bg-[#0d1322] p-4">
            <div className="text-[11px] uppercase tracking-wider text-slate-400">Resolved Issues</div>
            <div className="text-lg font-bold text-emerald-300 mt-1">{resolvedCount}</div>
          </div>
        </section>

        <section className="rounded-2xl border border-slate-400/15 bg-[#0d1322] overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-400/15 bg-[#11192c] flex items-center justify-between">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-slate-200">
              Posture Check Summary ({findings.length})
            </h2>
            <span className="text-[11px] text-slate-400">
              Private keys &amp; raw incidents hidden
            </span>
          </div>
          {findings.length === 0 ? (
            <div className="p-6 text-center text-xs text-slate-400">
              No active posture issues recorded on the latest scan.
            </div>
          ) : (
            <div className="divide-y divide-slate-400/10">
              {findings.map((f, idx) => (
                <div
                  key={`${f.title}-${idx}`}
                  className="px-5 py-3 flex items-center justify-between gap-3 text-xs"
                >
                  <div>
                    <div className="font-medium text-slate-100">{f.title}</div>
                    <div className="text-[11px] text-slate-400 mt-0.5">{f.category}</div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <span className="px-2 py-0.5 rounded border border-slate-500/30 bg-slate-800/50 text-[10px] uppercase text-slate-300">
                      {f.severity}
                    </span>
                    <span
                      className={`px-2 py-0.5 rounded border text-[10px] uppercase ${
                        f.status === "resolved"
                          ? "border-emerald-500/30 bg-emerald-500/15 text-emerald-300"
                          : "border-amber-500/30 bg-amber-500/15 text-amber-300"
                      }`}
                    >
                      {f.status}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
