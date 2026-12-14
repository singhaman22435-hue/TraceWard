"use client";

import Link from "next/link";
import { useMemo, useState } from "react";
import { Check, Copy, ShieldCheck } from "lucide-react";
import { BrandLogo } from "@/components/BrandLogo";

type StackKey = "Next.js" | "Express" | "Nginx" | "Cloudflare";

export default function SecurityHeadersBuilderPage() {
  const [stack, setStack] = useState<StackKey>("Next.js");
  const [enableHsts, setEnableHsts] = useState(true);
  const [enableCsp, setEnableCsp] = useState(true);
  const [frameMode, setFrameMode] = useState<"DENY" | "SAMEORIGIN">("DENY");
  const [referrerPolicy, setReferrerPolicy] = useState("strict-origin-when-cross-origin");
  const [allowCdnHost, setAllowCdnHost] = useState("");
  const [copied, setCopied] = useState(false);

  const cspValue = useMemo(() => {
    const cdn = allowCdnHost.trim().replace(/[^a-zA-Z0-9.*:/-]/g, "");
    const scriptSrc = cdn ? `'self' ${cdn}` : `'self'`;
    return [
      "default-src 'self'",
      `script-src ${scriptSrc}`,
      "style-src 'self' 'unsafe-inline'",
      "img-src 'self' data: https:",
      `frame-ancestors ${frameMode === "DENY" ? "'none'" : "'self'"}`,
      "base-uri 'self'",
      "form-action 'self'",
    ].join("; ");
  }, [allowCdnHost, frameMode]);

  const snippet = useMemo(() => {
    const headersList: Array<[string, string]> = [
      ["X-Content-Type-Options", "nosniff"],
      ["X-Frame-Options", frameMode],
      ["Referrer-Policy", referrerPolicy],
      ["Permissions-Policy", "camera=(), microphone=(), geolocation=()"],
      ["Cross-Origin-Opener-Policy", "same-origin"],
    ];
    if (enableHsts) {
      headersList.push(["Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload"]);
    }
    if (enableCsp) {
      headersList.push(["Content-Security-Policy", cspValue]);
    }

    if (stack === "Next.js") {
      const rows = headersList
        .map(([k, v]) => `          { key: "${k}", value: "${v}" },`)
        .join("\n");
      return `// next.config.ts
const nextConfig = {
  poweredByHeader: false,
  async headers() {
    return [
      {
        source: "/(.*)",
        headers: [
${rows}
        ],
      },
    ];
  },
};
export default nextConfig;`;
    }

    if (stack === "Express") {
      const sets = headersList
        .map(([k, v]) => `  res.setHeader("${k}", "${v}");`)
        .join("\n");
      return `// Express security headers middleware
app.disable("x-powered-by");
app.use((req, res, next) => {
${sets}
  next();
});`;
    }

    if (stack === "Nginx") {
      const directives = headersList
        .map(([k, v]) => `add_header ${k} "${v}" always;`)
        .join("\n");
      return `# /etc/nginx/conf.d/security-headers.conf
server_tokens off;
${directives}`;
    }

    const cfSets = headersList
      .map(([k, v]) => `  headers.set("${k}", "${v}");`)
      .join("\n");
    return `// Cloudflare Worker security header wrapper
export default {
  async fetch(request) {
    const response = await fetch(request);
    const headers = new Headers(response.headers);
${cfSets}
    headers.delete("x-powered-by");
    return new Response(response.body, {
      status: response.status,
      headers,
    });
  },
};`;
  }, [stack, enableHsts, enableCsp, frameMode, referrerPolicy, cspValue]);

  function handleCopy() {
    navigator.clipboard?.writeText(snippet).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  }

  return (
    <div className="min-h-screen bg-[#070b14] sg-grid-bg text-slate-100 p-6 sm:p-10">
      <div className="max-w-5xl mx-auto space-y-6">
        <header className="flex flex-wrap items-center justify-between gap-4 border-b border-white/[0.08] pb-5">
          <Link href="/" className="flex items-center gap-2.5 text-white hover:opacity-90">
            <BrandLogo size={32} />
            <div>
              <div className="text-sm font-bold tracking-tight">TraceWard</div>
              <div className="text-[11px] text-sky-300">Free Security Headers &amp; CSP Builder</div>
            </div>
          </Link>
          <Link
            href="/"
            className="px-3.5 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-xs font-semibold text-white"
          >
            Scan Your Live Site Free →
          </Link>
        </header>

        <div className="space-y-2">
          <h1 className="text-2xl sm:text-3xl font-bold text-white">
            HTTP Security Headers &amp; CSP Generator
          </h1>
          <p className="text-sm text-slate-400 max-w-2xl">
            Generate production-ready HSTS, CSP, Clickjacking, Referrer-Policy, and COOP configs for
            Next.js, Express, Nginx, or Cloudflare Workers—then verify them live in TraceWard.
          </p>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-5 rounded-2xl border border-slate-400/20 bg-[#0d1322] p-5 space-y-4">
            <h2 className="text-xs font-semibold uppercase tracking-wider text-sky-300 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4" />
              Policy Options
            </h2>

            <div>
              <label htmlFor="hb-stack" className="block text-xs font-medium text-slate-300 mb-1.5">
                Target Stack
              </label>
              <select
                id="hb-stack"
                name="stack"
                value={stack}
                onChange={(e) => setStack(e.target.value as StackKey)}
                className="w-full rounded-lg border border-slate-400/20 bg-[#070b14] px-3 py-2 text-xs text-white"
              >
                <option value="Next.js">Next.js (next.config.ts)</option>
                <option value="Express">Express / Node.js Middleware</option>
                <option value="Nginx">Nginx Reverse Proxy</option>
                <option value="Cloudflare">Cloudflare Worker</option>
              </select>
            </div>

            <div>
              <label htmlFor="hb-frame" className="block text-xs font-medium text-slate-300 mb-1.5">
                Clickjacking Protection (X-Frame-Options)
              </label>
              <select
                id="hb-frame"
                name="frameMode"
                value={frameMode}
                onChange={(e) => setFrameMode(e.target.value as "DENY" | "SAMEORIGIN")}
                className="w-full rounded-lg border border-slate-400/20 bg-[#070b14] px-3 py-2 text-xs text-white"
              >
                <option value="DENY">DENY (Block all iframes — Recommended)</option>
                <option value="SAMEORIGIN">SAMEORIGIN (Allow same-site iframes)</option>
              </select>
            </div>

            <div>
              <label htmlFor="hb-referrer" className="block text-xs font-medium text-slate-300 mb-1.5">
                Referrer-Policy
              </label>
              <select
                id="hb-referrer"
                name="referrerPolicy"
                value={referrerPolicy}
                onChange={(e) => setReferrerPolicy(e.target.value)}
                className="w-full rounded-lg border border-slate-400/20 bg-[#070b14] px-3 py-2 text-xs text-white"
              >
                <option value="strict-origin-when-cross-origin">
                  strict-origin-when-cross-origin (Recommended)
                </option>
                <option value="no-referrer">no-referrer (Maximum Privacy)</option>
              </select>
            </div>

            <div>
              <label htmlFor="hb-cdn" className="block text-xs font-medium text-slate-300 mb-1.5">
                Allowed External Script Host (optional)
              </label>
              <input
                id="hb-cdn"
                name="cdnHost"
                type="text"
                value={allowCdnHost}
                onChange={(e) => setAllowCdnHost(e.target.value)}
                placeholder="https://cdn.jsdelivr.net"
                className="w-full rounded-lg border border-slate-400/20 bg-[#070b14] px-3 py-2 text-xs text-white"
              />
            </div>

            <div className="space-y-2 pt-1">
              <label htmlFor="hb-hsts" className="flex items-center gap-2 text-xs text-slate-200 cursor-pointer">
                <input
                  id="hb-hsts"
                  name="enableHsts"
                  type="checkbox"
                  checked={enableHsts}
                  onChange={(e) => setEnableHsts(e.target.checked)}
                />
                Enforce Strict-Transport-Security (HSTS)
              </label>
              <label htmlFor="hb-csp" className="flex items-center gap-2 text-xs text-slate-200 cursor-pointer">
                <input
                  id="hb-csp"
                  name="enableCsp"
                  type="checkbox"
                  checked={enableCsp}
                  onChange={(e) => setEnableCsp(e.target.checked)}
                />
                Include Content-Security-Policy (CSP)
              </label>
            </div>
          </div>

          <div className="lg:col-span-7 rounded-2xl border border-slate-400/20 bg-[#0d1322] overflow-hidden flex flex-col">
            <div className="px-4 py-3 border-b border-slate-400/15 bg-[#11192c] flex items-center justify-between">
              <span className="text-xs font-mono text-sky-300">{stack} Configuration</span>
              <button
                type="button"
                onClick={handleCopy}
                className="px-3 py-1 rounded-md bg-blue-600 hover:bg-blue-500 text-xs font-semibold text-white inline-flex items-center gap-1.5 cursor-pointer"
              >
                {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                {copied ? "Copied" : "Copy Config"}
              </button>
            </div>
            <pre className="p-4 text-xs font-mono text-slate-200 bg-[#070b14] overflow-x-auto flex-1">
              {snippet}
            </pre>
          </div>
        </div>
      </div>
    </div>
  );
}
