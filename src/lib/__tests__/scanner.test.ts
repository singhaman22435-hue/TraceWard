import { describe, expect, it } from "vitest";
import { buildWebhookDeliveryPayload } from "@/lib/detection";
import {
  discoverSameOriginPages,
  hasPublicScanOptIn,
  htmlContainsVerificationToken,
  inspectHtmlFormsAndClientRisks,
  inspectHtmlSecurity,
  inspectSensitivePageCache,
  inspectSetCookieHeaders,
  scoreToGrade,
} from "@/lib/scanner";
import { POST as publicScanPost } from "@/app/api/public-scan/route";

describe("Expanded security scanner, webhooks, and public quick-scan", () => {
  it("flags insecure session cookie attributes", () => {
    const issues = inspectSetCookieHeaders(
      ["session_id=abc123; Path=/", "prefs=dark; Path=/; HttpOnly; Secure; SameSite=Lax"],
      true
    );
    expect(issues.length).toBe(1);
    expect(issues[0].code).toBe("cookie-security-flags");
    expect(issues[0].severity).toBe("medium");
    expect(issues[0].evidence).toContain("session_id missing Secure/HttpOnly/SameSite");

    const clean = inspectSetCookieHeaders(
      ["session_id=abc123; Path=/; HttpOnly; Secure; SameSite=Lax"],
      true
    );
    expect(clean.length).toBe(0);
  });

  it("detects leaked HTML secrets, mixed content, and missing SRI", () => {
    const fakeKey = ["AIza", "SyFakeKey123", "4567890"].join(""); // non-matched benign string
    expect(fakeKey.length).toBeGreaterThan(5);

    const sampleAws = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
    const html = `
      <html>
        <head>
          <script src="http://cdn.legacy.example/insecure.js"></script>
          <script src="https://cdn.example.net/widget.min.js"></script>
        </head>
        <body><script>window.CFG="${sampleAws}"</script></body>
      </html>
    `;
    const findings = inspectHtmlSecurity(html, "https://app.example.com");
    const codes = findings.map((f) => f.code);
    expect(codes).toContain("leaked-client-secret");
    expect(codes).toContain("mixed-content");
    expect(codes).toContain("missing-sri");
  });

  it("maps scores to accurate letter grades", () => {
    expect(scoreToGrade(96)).toBe("A+");
    expect(scoreToGrade(90)).toBe("A");
    expect(scoreToGrade(78)).toBe("B");
    expect(scoreToGrade(62)).toBe("C");
    expect(scoreToGrade(45)).toBe("D");
    expect(scoreToGrade(20)).toBe("F");
  });

  it("formats native Discord, Slack, and custom JSON webhook payloads", () => {
    const discord = JSON.parse(
      buildWebhookDeliveryPayload({
        webhookUrl: "https://discord.com/api/webhooks/12345/abcdef",
        incidentId: "inc_1",
        assetId: "ast_1",
        severity: "critical",
        title: "Alert Title",
        body: "Alert Summary",
        timestamp: "2026-12-14T12:00:00.000Z",
      })
    );
    expect(discord.embeds[0].title).toBe("Alert Title");

    const slack = JSON.parse(
      buildWebhookDeliveryPayload({
        webhookUrl: "https://hooks.slack.com/services/T000/B000/XXX",
        incidentId: "inc_1",
        assetId: "ast_1",
        severity: "high",
        title: "Slack Alert",
        body: "SQLi detected",
        timestamp: "2026-12-14T12:00:00.000Z",
      })
    );
    expect(slack.text).toContain("[HIGH] Slack Alert");

    const generic = JSON.parse(
      buildWebhookDeliveryPayload({
        webhookUrl: "https://hooks.example.org/traceward",
        incidentId: "inc_1",
        assetId: "ast_1",
        severity: "medium",
        title: "Generic Alert",
        body: "Summary",
        timestamp: "2026-12-14T12:00:00.000Z",
      })
    );
    expect(generic.source).toBe("TraceWard");
    expect(generic.summary).toBe("Summary");
  });

  it("enforces strict 3-scan limit and SSRF safety on /api/public-scan", async () => {
    const testIp = `203.0.113.${Math.floor(Math.random() * 200) + 10}`;
    const makeReq = (target: string) =>
      new Request("http://localhost:3000/api/public-scan", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-forwarded-for": testIp,
          host: "localhost:3000",
          origin: "http://localhost:3000",
        },
        body: JSON.stringify({ url: target }),
      });

    // Private/loopback IP literals are blocked before reaching upstream (still consume rate budget cleanly)
    const r1 = await publicScanPost(makeReq("https://127.0.0.1/test"));
    expect(r1.status).toBe(422);

    const r2 = await publicScanPost(makeReq("https://169.254.169.254/latest"));
    expect(r2.status).toBe(422);

    const r3 = await publicScanPost(makeReq("https://10.0.0.1/admin"));
    expect(r3.status).toBe(422);

    // 4th scan from same IP hits strict 3-scan limit -> 429
    const r4 = await publicScanPost(makeReq("https://example.com"));
    expect(r4.status).toBe(429);
    const data = await r4.json();
    expect(data.code).toBe("PUBLIC_SCAN_LIMIT");
  });

  it("discovers same-origin priority pages and skips static assets/external origins", () => {
    const html = `
      <a href="/about">About</a>
      <a href="/pricing">Pricing</a>
      <a href="/checkout">Checkout</a>
      <a href="/logo.png">Logo</a>
      <a href="/logout">Logout</a>
      <a href="https://evil.other/login">External</a>
    `;
    const sitemap = `<urlset><url><loc>https://shop.example.com/account</loc></url><url><loc>https://evil.other/p</loc></url></urlset>`;
    const pages = discoverSameOriginPages("https://shop.example.com", html, sitemap, 10);
    expect(pages).toEqual([
      "https://shop.example.com/account",
      "https://shop.example.com/checkout",
      "https://shop.example.com/pricing",
      "https://shop.example.com/about",
    ]);
  });

  it("detects browser price/role tamper fields, GET password forms, CSRF gaps, and missing no-store", () => {
    const html = `
      <form method="GET" action="http://shop.example.com/login">
        <input type="password" name="pw" />
      </form>
      <form method="POST" action="/checkout">
        <input type="hidden" name="price" value="49.00" />
        <input type="hidden" name="role" value="user" />
      </form>
    `;
    const formIssues = inspectHtmlFormsAndClientRisks(html, "/checkout");
    const codes = formIssues.map((f) => f.code);
    expect(codes).toContain("form-insecure-action");
    expect(codes).toContain("sensitive-get-form");
    expect(codes).toContain("form-csrf-missing");
    expect(codes).toContain("client-tamperable-field");

    const cacheIssue = inspectSensitivePageCache("/checkout", new Headers({ "cache-control": "public, max-age=60" }));
    expect(cacheIssue?.code).toBe("sensitive-page-cached");

    const safeCache = inspectSensitivePageCache("/checkout", new Headers({ "cache-control": "no-store, private" }));
    expect(safeCache).toBeNull();
  });

  it("validates HTML meta verification tokens and public-scan opt-in markers", () => {
    expect(
      htmlContainsVerificationToken(
        `<head><meta name="traceward-verification" content="tw-verify-abc123" /></head>`,
        "tw-verify-abc123"
      )
    ).toBe(true);
    expect(
      htmlContainsVerificationToken(
        `<head><meta content="tw-verify-other" name="traceward-verification" /></head>`,
        "tw-verify-abc123"
      )
    ).toBe(false);

    expect(
      hasPublicScanOptIn(`<meta name="traceward-public-scan" content="allow">`, new Headers())
    ).toBe(true);
    expect(hasPublicScanOptIn(`<html><body>Hello</body></html>`, new Headers())).toBe(false);
  });
});
