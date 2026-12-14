"use client";

import { useState } from "react";
import { BrandLogo } from "./BrandLogo";

interface AuthScreenProps {
  onSuccess: () => void;
}

export function AuthScreen({ onSuccess }: AuthScreenProps) {
  const [mode, setMode] = useState<"login" | "register">("register");
  const [email, setEmail] = useState("");
  const [name, setName] = useState("");
  const [workspaceName, setWorkspaceName] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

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
      <header className="max-w-6xl w-full mx-auto flex items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <BrandLogo size={36} />
          <span className="text-lg font-semibold tracking-tight text-white">TraceWard</span>
        </div>
        <span className="inline-flex items-center gap-2 px-3 py-1 rounded-full border border-blue-500/25 bg-blue-500/10 text-xs font-mono text-sky-300">
          <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
          Self-Hosted · Zero External APIs
        </span>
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
              Verify TLS, security headers, and DNS records for any public URL, then connect a
              fail-open API key to detect brute-force logins, injection probes, and traffic spikes
              in real time.
            </p>
          </div>

          <ul className="divide-y divide-white/[0.08] border-y border-white/[0.08]">
            <li className="py-3.5 flex items-start gap-3">
              <span className="w-2 h-2 rounded-full bg-sky-400 mt-2 shrink-0" />
              <div>
                <div className="text-sm font-semibold text-zinc-100">External Posture Checks</div>
                <p className="text-sm text-zinc-400 mt-0.5">
                  SSRF-guarded TLS inspection, HTTP headers, CORS, SPF/DMARC, and verified exposure
                  probes.
                </p>
              </div>
            </li>
            <li className="py-3.5 flex items-start gap-3">
              <span className="w-2 h-2 rounded-full bg-emerald-400 mt-2 shrink-0" />
              <div>
                <div className="text-sm font-semibold text-zinc-100">Live Ingestion Engine</div>
                <p className="text-sm text-zinc-400 mt-0.5">
                  Sliding-window brute-force, SQLi/XSS, and 5xx spike alerts streamed live over SSE.
                </p>
              </div>
            </li>
            <li className="py-3.5 flex items-start gap-3">
              <span className="w-2 h-2 rounded-full bg-amber-400 mt-2 shrink-0" />
              <div>
                <div className="text-sm font-semibold text-zinc-100">Stack-Aware Fix Guides</div>
                <p className="text-sm text-zinc-400 mt-0.5">
                  Copy-paste remediation configs for Next.js, Express, Nginx, WordPress, and
                  Cloudflare.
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
