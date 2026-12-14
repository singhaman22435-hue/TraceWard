import type { Metadata } from "next";
import "./globals.css";

const siteUrl = (
  process.env.NEXT_PUBLIC_SITE_URL ||
  process.env.RENDER_EXTERNAL_URL ||
  "https://traceward.onrender.com"
).replace(/\/+$/, "");

const title = "TraceWard — Security Posture & Live Threat Console";
const description =
  "Audit websites for TLS, security headers, CORS, SPF/DMARC, and exposed files, then stream live brute-force, SQLi, XSS, and 5xx threat alerts with stack-aware fix guides.";

export const metadata: Metadata = {
  metadataBase: new URL(siteUrl),
  title: {
    default: title,
    template: "%s | TraceWard",
  },
  description,
  applicationName: "TraceWard",
  keywords: [
    "TraceWard",
    "website security audit",
    "security posture monitoring",
    "live threat detection",
    "HTTP security headers scanner",
    "TLS certificate checker",
    "brute force detection",
    "SQL injection detection",
    "DevSecOps console",
    "Next.js security",
  ],
  authors: [{ name: "TraceWard" }],
  creator: "TraceWard",
  publisher: "TraceWard",
  alternates: {
    canonical: "/",
  },
  robots: {
    index: true,
    follow: true,
    googleBot: {
      index: true,
      follow: true,
      "max-snippet": -1,
      "max-image-preview": "large",
      "max-video-preview": -1,
    },
  },
  openGraph: {
    type: "website",
    url: siteUrl,
    siteName: "TraceWard",
    title,
    description,
    locale: "en_US",
  },
  twitter: {
    card: "summary_large_image",
    title,
    description,
  },
};

const structuredData = {
  "@context": "https://schema.org",
  "@graph": [
    {
      "@type": "SoftwareApplication",
      name: "TraceWard",
      applicationCategory: "SecurityApplication",
      operatingSystem: "Web, Linux, Docker",
      url: siteUrl,
      description,
      offers: {
        "@type": "Offer",
        price: "0",
        priceCurrency: "USD",
        description: "Free Open Developer Beta with external posture audits and live threat ingestion.",
      },
      featureList: [
        "SSRF-guarded external TLS, HTTP header, CORS, SPF, and DMARC posture audits",
        "DNS-verified sensitive exposure probes (.env, .git)",
        "Fail-open runtime telemetry API (/api/v1/ingest) with Server-Sent Events (SSE)",
        "Sliding-window brute-force, SQLi, XSS, path traversal, and 5xx spike detection",
        "Copy-paste remediation fix guides for Next.js, Express, Nginx, WordPress, and Cloudflare",
        "HMAC-SHA256 signed alert webhooks (X-TraceWard-Signature)",
      ],
    },
    {
      "@type": "FAQPage",
      mainEntity: [
        {
          "@type": "Question",
          name: "What security checks does TraceWard run on my website?",
          acceptedAnswer: {
            "@type": "Answer",
            text: "TraceWard runs SSRF-protected checks for TLS 1.2/1.3 certificates, HSTS, Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, permissive CORS, SPF/DMARC DNS records, and domain-verified .env or .git exposure probes.",
          },
        },
        {
          "@type": "Question",
          name: "How does TraceWard detect live threats without slowing down my app?",
          acceptedAnswer: {
            "@type": "Answer",
            text: "Your backend sends lightweight asynchronous telemetry events to /api/v1/ingest using a fail-open API key. TraceWard detects brute-force bursts, SQL injection, XSS, path traversal, and 5xx spikes in real time and streams incidents over SSE.",
          },
        },
        {
          "@type": "Question",
          name: "Which frameworks and stacks have fix guides in TraceWard?",
          acceptedAnswer: {
            "@type": "Answer",
            text: "TraceWard includes copy-paste remediation configurations tailored for Next.js, Express, Nginx, WordPress, Cloudflare, and generic web applications.",
          },
        },
        {
          "@type": "Question",
          name: "Is TraceWard free to test?",
          acceptedAnswer: {
            "@type": "Answer",
            text: "Yes. TraceWard is open for a free developer beta on traceward.onrender.com and can also be self-hosted with Docker and PostgreSQL or SQLite with zero external paid API dependencies.",
          },
        },
      ],
    },
  ],
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-[#070b14] text-slate-100 antialiased">
        <script
          type="application/ld+json"
          dangerouslySetInnerHTML={{ __html: JSON.stringify(structuredData) }}
        />
        {children}
      </body>
    </html>
  );
}
