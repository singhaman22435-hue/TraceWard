import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "TraceWard — Security Posture & Live Threat Console",
  description:
    "Self-hosted, zero-external-API security auditing, live event monitoring, alerts, and stack-specific fix guides.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-[#070b14] text-slate-100 antialiased">
        {children}
      </body>
    </html>
  );
}
