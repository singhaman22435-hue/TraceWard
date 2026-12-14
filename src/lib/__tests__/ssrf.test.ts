import type { LookupAddress } from "node:dns";
import dns from "node:dns/promises";
import { afterEach, describe, expect, it, vi } from "vitest";
import { assertSafePublicUrl, isPrivateOrReservedIp, isPrivateOrReservedIpv4 } from "@/lib/ssrf";

describe("SSRF Protection", () => {
  it("blocks private, loopback, CGNAT, and metadata IPv4 ranges", () => {
    const blocked = [
      "127.0.0.1",
      "127.255.255.254",
      "10.0.0.1",
      "10.255.0.5",
      "172.16.0.1",
      "172.31.255.254",
      "192.168.1.1",
      "169.254.169.254",
      "100.64.0.1",
      "0.0.0.0",
      "224.0.0.1",
      "255.255.255.255",
    ];
    for (const ip of blocked) {
      expect(isPrivateOrReservedIpv4(ip)).toBe(true);
      expect(isPrivateOrReservedIp(ip)).toBe(true);
    }
  });

  it("allows legitimate public IPv4 addresses", () => {
    const allowed = ["1.1.1.1", "8.8.8.8", "93.184.216.34", "172.32.0.1", "192.167.1.1"];
    for (const ip of allowed) {
      expect(isPrivateOrReservedIpv4(ip)).toBe(false);
      expect(isPrivateOrReservedIp(ip)).toBe(false);
    }
  });

  it("blocks loopback, link-local, ULA, and IPv4-mapped private IPv6", () => {
    const blocked = [
      "::1",
      "::",
      "fe80::1",
      "fc00::1",
      "fd12:3456:789a::1",
      "::ffff:127.0.0.1",
      "::ffff:169.254.169.254",
      "::ffff:7f00:1",
      "ff02::1",
    ];
    for (const ip of blocked) {
      expect(isPrivateOrReservedIp(ip)).toBe(true);
    }
  });

  it("allows public IPv6 addresses", () => {
    expect(isPrivateOrReservedIp("2606:4700:4700::1111")).toBe(false);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("pins resolved public IPs and rejects mixed or rebound private DNS answers", async () => {
    const literalRes = await assertSafePublicUrl("https://93.184.216.34/health");
    expect(literalRes.resolvedIps).toEqual(["93.184.216.34"]);

    const lookupSpy = vi.spyOn(dns, "lookup");
    lookupSpy.mockResolvedValueOnce([{ address: "93.184.216.34", family: 4 }] as unknown as LookupAddress);
    const publicRes = await assertSafePublicUrl("https://example.org/webhook");
    expect(publicRes.resolvedIps).toEqual(["93.184.216.34"]);

    // Mixed public + loopback DNS answer (DNS rebinding / multi-A record attack) must reject
    lookupSpy.mockResolvedValueOnce([
      { address: "93.184.216.34", family: 4 },
      { address: "127.0.0.1", family: 4 },
    ] as unknown as LookupAddress);
    await expect(assertSafePublicUrl("https://rebind.example.org/hook")).rejects.toThrowError(
      /private\/reserved and blocked/
    );

    // IPv4-mapped IPv6 metadata address must reject
    lookupSpy.mockResolvedValueOnce([{ address: "::ffff:169.254.169.254", family: 6 }] as unknown as LookupAddress);
    await expect(assertSafePublicUrl("https://meta.example.org/hook")).rejects.toThrowError(
      /private\/reserved and blocked/
    );
  });
});
