"use client";

import Link from "next/link";
import { useRef, useState } from "react";
import { Lock, Search, ShieldCheck, Sparkles, Zap } from "lucide-react";
import { BrandLogo } from "./BrandLogo";

interface AuthScreenProps {
  onSuccess: () => void;
}

interface PublicScanResult {
  grade: string;
  score: number;
  hostname: string;
  finalUrl: string;
  responseMs: number;
  sslDaysRemaining: number | null;
  remainingScans: number;
  totalIssues: number;
  lockedCount: number;
  topFindings: Array<{
    title: string;
    category: string;
    severity: string;
    evidence: string;
  }>;
}

export function AuthScreen({ onSuccess }: AuthScreenProps) {
  const [mode, setMode] = useState<"login" | "register">("register");
  const [email, setEmail] = useState("");
  const [name, setName] = useState("");
  const [workspaceName, setWorkspaceName] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  const [scanUrl, setScanUrl] = useState("");
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [scanResult, setScanResult] = useState<PublicScanResult | null>(null);
  const [scansRemaining, setScansRemaining] = useState<number>(3);
  const authNameRef = useRef<HTMLInputElement>(null);

  async function handleQuickScan(e: React.FormEvent) {
    e.preventDefault();
    if (!scanUrl.trim()) return;
    setScanning(true);
    setScanError(null);
    try {
      const res = await fetch("/api/public-scan", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ url: scanUrl }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        if (res.status === 429) setScansRemaining(0);
        setScanError(data?.error || "Quick scan failed.");
        return;
      }
      setScanResult(data as PublicScanResult);
      if (typeof data.remainingScans === "number") {
        setScansRemaining(data.remainingScans);
      }
    } catch {
      setScanError("Network error while scanning URL.");
    } finally {
      setScanning(false);
    }
  }

  function focusSignup() {
    setMode("register");
    setError(null);
    setTimeout(() => authNameRef.current?.focus(), 60);
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      const endpoint = mode === "register" ? "/api/auth/register" : "/api/auth/login";
      const payload =
        mode === "register"
          ? { email, name, password, workspaceName: workspaceName || undefined }
          : { email, password };

      const res = await fetch(endpoint, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setError(data?.error || "Authentication failed.");
        return;
      }
      onSuccess();
    } catch {
      setError("Network error while connecting to TraceWard.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="min-h-screen bg-[#090b10] sg-grid-bg flex flex-col justify-between p-6 sm:p-10">
      <header className="max-w-6xl w-full mx-auto flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <BrandLogo size={36} />
          <span className="text-lg font-semibold tracking-tight text-white">TraceWard</span>
        </div>
        <div className="flex items-center gap-3">
          <Link
            href="/tools/headers"
            className="text-xs font-medium text-zinc-300 hover:text-white transition"
          >
            Header &amp; CSP Builder
          </Link>
          <span className="inline-flex items-center gap-2 px-3 py-1 rounded-full border border-blue-500/25 bg-blue-500/10 text-xs font-mono text-sky-300">
            <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
            Open Beta · Free Quick Scan
          </span>
        </div>
      </header>

      <main className="max-w-6xl w-full mx-auto my-auto py-10 grid grid-cols-1 lg:grid-cols-12 gap-12 lg:gap-16 items-center">
        <div className="lg:col-span-6 space-y-7">
          <div className="space-y-4">
            <p className="text-xs font-mono font-semibold uppercase tracking-widest text-sky-400">
              Security Posture &amp; Runtime Telemetry
            </p>
            <h1 className="text-4xl sm:text-5xl font-bold tracking-tight text-white leading-[1.12]">
              Audit websites and catch{" "}
              <span className="bg-gradient-to-r from-sky-400 to-emerald-400 bg-clip-text text-transparent">
                live app threats
              </span>{" "}
              in one console.
            </h1>
            <p className="text-base sm:text-lg text-zinc-300 leading-relaxed max-w-xl">
              Try an instant SSRF-guarded website check below, then create a free workspace for
              continuous monitoring, leak probes, and live attack detection.
            </p>
          </div>

          {/* Instant Try-Before-Signup Public Scanner (3 Free Scans/hr) */}
          <div className="rounded-2xl border border-blue-500/30 bg-[#0d1322]/95 p-4 space-y-3 shadow-lg shadow-blue-950/30">
            <div className="flex items-center justify-between gap-2 text-xs">
              <span className="font-semibold text-white inline-flex items-center gap-1.5">
                <Search className="w-3.5 h-3.5 text-sky-400" />
                Owner-Locked Quick Check
              </span>
              <span className="font-mono text-[11px] px-2 py-0.5 rounded-full border border-sky-500/30 bg-sky-500/10 text-sky-300">
                {scansRemaining}/3 free checks left
              </span>
            </div>
            <p className="text-[11px] text-zinc-400">
              Private by default so outsiders never see your weaknesses. Test{" "}
              <button
                type="button"
                onClick={() => setScanUrl("https://traceward.onrender.com")}
                className="text-sky-400 hover:underline font-mono cursor-pointer"
              >
                traceward.onrender.com
              </button>{" "}
              or verify your own workspace with your API key to unlock all pages.
            </p>
            <form onSubmit={handleQuickScan} className="flex flex-col sm:flex-row gap-2">
              <label htmlFor="quick-scan-url" className="sr-only">
                Website URL to scan
              </label>
              <input
                id="quick-scan-url"
                name="quickScanUrl"
                type="text"
                required
                value={scanUrl}
                onChange={(e) => setScanUrl(e.target.value)}
                placeholder="https://traceward.onrender.com"
                disabled={scansRemaining === 0 || scanning}
                className="flex-1 rounded-lg border border-white/[0.12] bg-[#070b14] px-3 py-2 text-sm text-zinc-100 placeholder-zinc-500 focus:border-blue-500 focus:outline-none disabled:opacity-60"
              />
              <button
                type="submit"
                disabled={scanning || scansRemaining === 0}
                className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-xs font-semibold text-white shrink-0 cursor-pointer"
              >
                {scanning ? "Scanning..." : scansRemaining === 0 ? "Limit Reached" : "Scan Demo / Opted-In"}
              </button>
            </form>

            {scanError && (
              <div className="rounded-lg border border-rose-500/35 bg-rose-500/10 px-3 py-2 text-xs text-rose-200 flex items-center justify-between gap-2 flex-wrap">
                <span>{scanError}</span>
                {scansRemaining === 0 && (
                  <button
                    type="button"
                    onClick={focusSignup}
                    className="px-2.5 py-1 rounded bg-blue-600 hover:bg-blue-500 text-[11px] font-semibold text-white cursor-pointer"
                  >
                    Create Free Account →
                  </button>
                )}
              </div>
            )}

            {scanResult && (
              <div className="rounded-xl border border-white/[0.08] bg-[#070b14] p-3.5 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.08] pb-2.5">
                  <div>
                    <div className="text-xs font-mono text-sky-300">{scanResult.hostname}</div>
                    <div className="text-[11px] text-zinc-400">
                      {scanResult.responseMs} ms ·{" "}
                      {typeof scanResult.sslDaysRemaining === "number"
                        ? `TLS valid (${scanResult.sslDaysRemaining}d left)`
                        : "TLS checked"}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    <span
                      className={`px-2.5 py-1 rounded-md text-xs font-bold border ${
                        scanResult.score >= 85
                          ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/35"
                          : scanResult.score >= 60
                            ? "bg-amber-500/15 text-amber-300 border-amber-500/35"
                            : "bg-rose-500/15 text-rose-300 border-rose-500/35"
                      }`}
                    >
                      Grade {scanResult.grade} · {scanResult.score}/100
                    </span>
                  </div>
                </div>

                {scanResult.topFindings.length === 0 ? (
                  <div className="text-xs text-emerald-300">
                    No passive posture issues detected on initial checks.
                  </div>
                ) : (
                  <div className="space-y-1.5">
                    {scanResult.topFindings.map((f, i) => (
                      <div key={i} className="flex items-center justify-between gap-2 text-xs">
                        <span className="text-zinc-200 truncate">{f.title}</span>
                        <span className="px-1.5 py-0.5 rounded border border-amber-500/30 bg-amber-500/10 text-[10px] uppercase text-amber-300 shrink-0">
                          {f.severity}
                        </span>
                      </div>
                    ))}
                  </div>
                )}

                <div className="pt-2 border-t border-white/[0.08] flex flex-wrap items-center justify-between gap-2">
                  <span className="text-[11px] text-zinc-400 flex items-center gap-1">
                    <Lock className="w-3 h-3 text-amber-400" />
                    {scanResult.lockedCount > 0
                      ? `+${scanResult.lockedCount} more finding(s), copy-paste fixes & .env probes locked`
                      : "Unlock copy-paste Fix Guides, .env probes & live SSE threat alerts"}
                  </span>
                  <button
                    type="button"
                    onClick={focusSignup}
                    className="text-xs font-semibold text-sky-400 hover:text-sky-300 cursor-pointer"
                  >
                    Create Free Workspace →
                  </button>
                </div>
              </div>
            )}
          </div>

          <ul className="divide-y divide-white/[0.08] border-y border-white/[0.08]">
            <li className="py-3 flex items-start gap-3">
              <ShieldCheck className="w-4 h-4 text-sky-400 mt-0.5 shrink-0" />
              <div>
                <div className="text-sm font-semibold text-zinc-100">
                  Deep Website &amp; Secret Audits
                </div>
                <p className="text-xs text-zinc-400 mt-0.5">
                  TLS expiry countdowns, cookie flags, leaked HTML API keys, mixed content, DNS
                  SPF/DMARC, and domain-verified `.env` / `.git` / backup probes.
                </p>
              </div>
            </li>
            <li className="py-3 flex items-start gap-3">
              <Zap className="w-4 h-4 text-emerald-400 mt-0.5 shrink-0" />
              <div>
                <div className="text-sm font-semibold text-zinc-100">
                  Fail-Open Live Attacks + Slack &amp; Discord Alerts
                </div>
                <p className="text-xs text-zinc-400 mt-0.5">
                  Catch brute-force logins, SQLi, XSS, and 5xx spikes over SSE with HMAC-signed
                  webhooks and Discord/Slack notifications.
                </p>
              </div>
            </li>
            <li className="py-3 flex items-start gap-3">
              <Sparkles className="w-4 h-4 text-amber-400 mt-0.5 shrink-0" />
              <div>
                <div className="text-sm font-semibold text-zinc-100">
                  Stack Fix Patches, Badges &amp; Client Scorecards
                </div>
                <p className="text-xs text-zinc-400 mt-0.5">
                  One-click remediation for Next.js, Express, Nginx &amp; Cloudflare, plus README
                  badges and shareable client security scorecards.
                </p>
              </div>
            </li>
          </ul>
        </div>

        <div className="lg:col-span-6">
          <div className="rounded-2xl border border-white/[0.12] bg-[#11141b]/95 backdrop-blur p-7 sm:p-8 shadow-2xl shadow-black/60">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/[0.08] pb-5 mb-6">
              <div>
                <h2 className="text-lg font-semibold text-white">
                  {mode === "register" ? "Create security workspace" : "Sign in to workspace"}
                </h2>
                <p className="text-xs text-zinc-400 mt-0.5">
                  {mode === "register"
                    ? "Set up your local account to monitor sites and APIs."
                    : "Enter your workspace credentials to continue."}
                </p>
              </div>
              <div className="flex rounded-lg bg-[#090b10] p-1 border border-white/[0.08] text-xs">
                <button
                  type="button"
                  onClick={() => {
                    setMode("register");
                    setError(null);
                  }}
                  className={`px-3 py-1.5 rounded-md transition cursor-pointer ${
                    mode === "register"
                      ? "bg-blue-600 text-white font-medium"
                      : "text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  Register
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setMode("login");
                    setError(null);
                  }}
                  className={`px-3 py-1.5 rounded-md transition cursor-pointer ${
                    mode === "login"
                      ? "bg-blue-600 text-white font-medium"
                      : "text-zinc-400 hover:text-zinc-200"
                  }`}
                >
                  Sign in
                </button>
              </div>
            </div>

            <form onSubmit={handleSubmit} className="space-y-4">
              {mode === "register" && (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5">
                  <div>
                    <label
                      htmlFor="auth-name"
                      className="block text-sm font-medium text-zinc-200 mb-1.5"
                    >
                      Name
                    </label>
                    <input
                      ref={authNameRef}
                      id="auth-name"
                      name="name"
                      type="text"
                      autoComplete="name"
                      required
                      minLength={2}
                      maxLength={80}
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                      placeholder="Alex Rivera"
                      className="w-full rounded-lg border border-white/[0.12] bg-[#090b10] px-3.5 py-2.5 text-sm text-zinc-100 placeholder-zinc-500 focus:border-blue-500 focus:outline-none"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="auth-workspace"
                      className="block text-sm font-medium text-zinc-200 mb-1.5"
                    >
                      Workspace <span className="text-zinc-500 font-normal">(optional)</span>
                    </label>
                    <input
                      id="auth-workspace"
                      name="workspaceName"
                      type="text"
                      autoComplete="organization"
                      maxLength={80}
                      value={workspaceName}
                      onChange={(e) => setWorkspaceName(e.target.value)}
                      placeholder="Acme Security"
                      className="w-full rounded-lg border border-white/[0.12] bg-[#090b10] px-3.5 py-2.5 text-sm text-zinc-100 placeholder-zinc-500 focus:border-blue-500 focus:outline-none"
                    />
                  </div>
                </div>
              )}

              <div>
                <label
                  htmlFor="auth-email"
                  className="block text-sm font-medium text-zinc-200 mb-1.5"
                >
                  Email Address
                </label>
                <input
                  id="auth-email"
                  name="email"
                  type="email"
                  autoComplete="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="you@company.com"
                  className="w-full rounded-lg border border-white/[0.12] bg-[#090b10] px-3.5 py-2.5 text-sm text-zinc-100 placeholder-zinc-500 focus:border-blue-500 focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="auth-password"
                  className="block text-sm font-medium text-zinc-200 mb-1.5"
                >
                  Password
                </label>
                <input
                  id="auth-password"
                  name="password"
                  type="password"
                  autoComplete={mode === "register" ? "new-password" : "current-password"}
                  required
                  minLength={8}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Minimum 8 characters"
                  className="w-full rounded-lg border border-white/[0.12] bg-[#090b10] px-3.5 py-2.5 text-sm text-zinc-100 placeholder-zinc-500 focus:border-blue-500 focus:outline-none"
                />
              </div>

              {error && (
                <div
                  role="alert"
                  className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-sm text-rose-300"
                >
                  {error}
                </div>
              )}

              <button
                type="submit"
                disabled={loading}
                className="w-full py-2.5 px-4 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-sm font-semibold text-white shadow-lg shadow-blue-950/50 transition cursor-pointer"
              >
                {loading
                  ? "Securing session..."
                  : mode === "register"
                    ? "Create Workspace"
                    : "Sign In"}
              </button>
            </form>
          </div>
        </div>
      </main>

      <section
        aria-label="Frequently Asked Questions"
        className="max-w-6xl w-full mx-auto pb-8 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4"
      >
        {[
          {
            q: "What does TraceWard audit?",
            a: "TLS certificates, HSTS, CSP, CORS, SPF/DMARC DNS records, plus domain-verified .env and .git exposure checks.",
          },
          {
            q: "How does live threat detection work?",
            a: "Connect a fail-open API key to stream login bursts, SQLi/XSS probes, and 5xx spikes in real time over SSE.",
          },
          {
            q: "Which stacks have Fix Guides?",
            a: "Copy-paste patches tailored for Next.js, Express, Nginx, WordPress, Cloudflare, and generic backends.",
          },
          {
            q: "Is TraceWard free to test?",
            a: "Yes — open developer beta is free to test live, or self-host via Docker with PostgreSQL or SQLite.",
          },
        ].map((item) => (
          <div
            key={item.q}
            className="rounded-xl border border-white/[0.08] bg-[#11141b]/70 p-4 space-y-1.5"
          >
            <h2 className="text-xs font-semibold text-zinc-100">{item.q}</h2>
            <p className="text-xs text-zinc-400 leading-relaxed">{item.a}</p>
          </div>
        ))}
      </section>

      <footer className="max-w-6xl w-full mx-auto text-xs text-zinc-400 flex flex-wrap items-center justify-between gap-2 pt-4 border-t border-white/[0.06]">
        <span>PostgreSQL / SQLite · Scrypt + HMAC Sessions</span>
        <span>SSRF-Protected Scanner &amp; Fail-Open SDK</span>
      </footer>
    </div>
  );
}
