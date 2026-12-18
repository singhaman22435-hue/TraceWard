import { describe, expect, it } from "vitest";
import {
  generateApiKey,
  generateTrackingToken,
  hashPassword,
  safeEqualString,
  safeJsonStringify,
  verifyPassword,
} from "@/lib/security";
import { checkSlidingWindow, getClientIpFromHeaders } from "@/lib/rate-limit";

describe("Security primitives", () => {
  it("hashes and verifies passwords with scrypt + timingSafeEqual", () => {
    const hash = hashPassword("CorrectHorseBatteryStaple!");
    expect(hash.startsWith("scrypt$")).toBe(true);
    expect(verifyPassword("CorrectHorseBatteryStaple!", hash)).toBe(true);
    expect(verifyPassword("wrong-password", hash)).toBe(false);
    expect(verifyPassword("anything", "malformed-hash")).toBe(false);
  });

  it("generates branded tw_live_ API keys and tw_trk_ tracking tokens", () => {
    const key = generateApiKey();
    expect(key.rawKey.startsWith("tw_live_")).toBe(true);
    expect(key.keyPrefix).toBe(key.rawKey.slice(0, 14));
    expect(key.keyHash).toMatch(/^[0-9a-f]{64}$/);

    const trk = generateTrackingToken();
    expect(trk.startsWith("tw_trk_")).toBe(true);
  });

  it("handles constant-time string comparisons safely", () => {
    expect(safeEqualString("abc", "abc")).toBe(true);
    expect(safeEqualString("abc", "abd")).toBe(false);
    expect(safeEqualString("abc", "abcd")).toBe(false);
  });

  it("bounds oversized JSON serialization without crashing", () => {
    const huge = { data: "x".repeat(20_000) };
    const result = safeJsonStringify(huge, 1024);
    expect(result.length).toBeLessThanOrEqual(1024);
    expect(result).toContain("truncated");
  });

  it("enforces sliding window rate limits cleanly", () => {
    const key = `test-rl-${Date.now()}`;
    expect(checkSlidingWindow(key, 3, 10_000).allowed).toBe(true);
    expect(checkSlidingWindow(key, 3, 10_000).allowed).toBe(true);
    expect(checkSlidingWindow(key, 3, 10_000).allowed).toBe(true);
    const fourth = checkSlidingWindow(key, 3, 10_000);
    expect(fourth.allowed).toBe(false);
    expect(fourth.remaining).toBe(0);
  });

  it("reads cf-connecting-ip only when TRUST_CLOUDFLARE=1 and validates IP format", () => {
    const headers = new Headers({
      "cf-connecting-ip": "203.0.113.77",
      "x-forwarded-for": "198.51.100.10",
    });

    const prev = process.env.TRUST_CLOUDFLARE;
    try {
      delete process.env.TRUST_CLOUDFLARE;
      expect(getClientIpFromHeaders(headers)).toBe("198.51.100.10");

      process.env.TRUST_CLOUDFLARE = "1";
      expect(getClientIpFromHeaders(headers)).toBe("203.0.113.77");

      const spoofed = new Headers({
        "cf-connecting-ip": "not-an-ip; DROP TABLE",
        "x-forwarded-for": "198.51.100.10",
      });
      expect(getClientIpFromHeaders(spoofed)).toBe("198.51.100.10");
    } finally {
      if (prev === undefined) delete process.env.TRUST_CLOUDFLARE;
      else process.env.TRUST_CLOUDFLARE = prev;
    }
  });
});
