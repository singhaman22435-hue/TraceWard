import { NextRequest, NextResponse } from "next/server";

const MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

export function proxy(request: NextRequest) {
  const { pathname } = request.nextUrl;
  const method = request.method.toUpperCase();

  if (method === "TRACE" || method === "TRACK") {
    return NextResponse.json({ error: "Method not allowed." }, { status: 405 });
  }

  // Enforce Same-Origin / CSRF guard on cookie-authenticated API mutations
  // Exempt /api/v1/ingest (x-api-key), /api/v1/benchmark (x-api-key), and /api/v1/track (tw_trk_ origin-verified beacon)
  if (
    pathname.startsWith("/api/") &&
    pathname !== "/api/v1/ingest" &&
    pathname !== "/api/v1/benchmark" &&
    pathname !== "/api/v1/track" &&
    MUTATING_METHODS.has(method)
  ) {
    const secFetchSite = request.headers.get("sec-fetch-site")?.trim().toLowerCase();
    if (secFetchSite === "cross-site") {
      return NextResponse.json(
        { error: "Cross-site state-changing request rejected.", code: "CSRF_BLOCKED" },
        { status: 403 }
      );
    }

    const origin = request.headers.get("origin")?.trim();
    const host = (request.headers.get("x-forwarded-host") || request.headers.get("host"))
      ?.split(",")[0]
      ?.trim()
      .toLowerCase();

    if (origin && host) {
      let originHost = "";
      try {
        originHost = new URL(origin).host.toLowerCase();
      } catch {
        return NextResponse.json(
          { error: "Invalid Origin header.", code: "CSRF_BLOCKED" },
          { status: 403 }
        );
      }
      if (originHost !== host) {
        return NextResponse.json(
          { error: "Cross-origin request rejected.", code: "CSRF_BLOCKED" },
          { status: 403 }
        );
      }
    }
  }

  return NextResponse.next();
}

export const config = {
  matcher: ["/api/:path*"],
};
