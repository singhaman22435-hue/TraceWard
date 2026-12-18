import dns from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";

const MAX_REDIRECTS = 3;
const MAX_RESPONSE_BYTES = 256 * 1024; // 256 KB cap to prevent OOM
const DEFAULT_TIMEOUT_MS = 8000;

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let num = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const octet = Number(part);
    if (octet < 0 || octet > 255) return null;
    num = (num << 8) | octet;
  }
  return num >>> 0;
}

function inCidrV4(ipInt: number, baseIp: string, prefixLen: number): boolean {
  const base = ipv4ToInt(baseIp);
  if (base === null) return false;
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return (ipInt & mask) === (base & mask);
}

export function isPrivateOrReservedIpv4(ip: string): boolean {
  const ipInt = ipv4ToInt(ip);
  if (ipInt === null) return true;
  return (
    inCidrV4(ipInt, "0.0.0.0", 8) || // Current network
    inCidrV4(ipInt, "10.0.0.0", 8) || // Private RFC1918
    inCidrV4(ipInt, "100.64.0.0", 10) || // CGNAT RFC6598
    inCidrV4(ipInt, "127.0.0.0", 8) || // Loopback
    inCidrV4(ipInt, "169.254.0.0", 16) || // Link-local / Cloud metadata
    inCidrV4(ipInt, "172.16.0.0", 12) || // Private RFC1918
    inCidrV4(ipInt, "192.0.0.0", 24) || // IETF protocol assignments
    inCidrV4(ipInt, "192.0.2.0", 24) || // TEST-NET-1
    inCidrV4(ipInt, "192.168.0.0", 16) || // Private RFC1918
    inCidrV4(ipInt, "198.18.0.0", 15) || // Benchmarking
    inCidrV4(ipInt, "198.51.100.0", 24) || // TEST-NET-2
    inCidrV4(ipInt, "203.0.113.0", 24) || // TEST-NET-3
    inCidrV4(ipInt, "224.0.0.0", 4) || // Multicast
    inCidrV4(ipInt, "240.0.0.0", 4) // Reserved / Broadcast
  );
}

export function isPrivateOrReservedIp(rawIp: string): boolean {
  const ip = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, "");
  const version = net.isIP(ip);
  if (version === 4) {
    return isPrivateOrReservedIpv4(ip);
  }
  if (version === 6) {
    // Strip zone index if present
    const clean = ip.split("%")[0];
    if (clean === "::" || clean === "::1") return true;
    if (clean.startsWith("fc") || clean.startsWith("fd")) return true; // ULA fc00::/7
    if (clean.startsWith("fe8") || clean.startsWith("fe9") || clean.startsWith("fea") || clean.startsWith("feb")) {
      return true; // Link-local fe80::/10
    }
    if (clean.startsWith("ff")) return true; // Multicast ff00::/8
    if (clean.startsWith("2001:db8:")) return true; // Documentation
    if (clean.startsWith("::ffff:")) {
      const tail = clean.slice(7);
      if (net.isIP(tail) === 4) {
        return isPrivateOrReservedIpv4(tail);
      }
      // Hex IPv4-mapped form e.g. ::ffff:7f00:1 or ::ffff:7f00:0001
      const hexParts = tail.split(":");
      if (hexParts.length === 2) {
        const hi = Number.parseInt(hexParts[0], 16);
        const lo = Number.parseInt(hexParts[1], 16);
        if (!Number.isNaN(hi) && !Number.isNaN(lo)) {
          const v4 = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
          return isPrivateOrReservedIpv4(v4);
        }
      }
      return true;
    }
    // Block 6to4 and Teredo tunnels as precautionary SSRF protection
    if (clean.startsWith("2002:") || clean.startsWith("2001:0:")) return true;
    return false;
  }
  return true;
}

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "metadata.google.internal",
  "metadata",
  "instance-data",
]);

export interface SafeUrlValidation {
  url: URL;
  resolvedIps: string[];
}

export async function assertSafePublicUrl(rawUrl: string): Promise<SafeUrlValidation> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error("Invalid URL format.");
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("Only http:// and https:// URLs are permitted.");
  }
  if (parsed.username || parsed.password) {
    throw new Error("URLs containing embedded credentials are not permitted.");
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, "");
  if (!hostname) {
    throw new Error("URL must include a hostname.");
  }
  if (
    BLOCKED_HOSTNAMES.has(hostname) ||
    hostname.endsWith(".localhost") ||
    hostname.endsWith(".local") ||
    hostname.endsWith(".internal")
  ) {
    throw new Error("Scanning local or internal hostnames is blocked for SSRF protection.");
  }

  if (net.isIP(hostname.replace(/^\[|\]$/g, "")) !== 0) {
    if (isPrivateOrReservedIp(hostname)) {
      throw new Error("Target IP address is in a private or reserved range.");
    }
    return { url: parsed, resolvedIps: [hostname] };
  }

  let addresses: Array<{ address: string; family: number }>;
  try {
    addresses = await dns.lookup(hostname, { all: true, verbatim: true });
  } catch {
    throw new Error(`DNS resolution failed for ${hostname}.`);
  }

  if (!addresses || addresses.length === 0) {
    throw new Error(`No DNS records found for ${hostname}.`);
  }

  for (const addr of addresses) {
    if (isPrivateOrReservedIp(addr.address)) {
      throw new Error(
        `Resolved IP (${addr.address}) for ${hostname} is private/reserved and blocked.`
      );
    }
  }

  return {
    url: parsed,
    resolvedIps: addresses.map((a) => a.address),
  };
}

export async function readBodyWithLimit(
  response: Response,
  maxBytes = MAX_RESPONSE_BYTES
): Promise<string> {
  if (!response.body) return "";
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      if (total + value.byteLength > maxBytes) {
        const remaining = maxBytes - total;
        if (remaining > 0) {
          chunks.push(value.slice(0, remaining));
        }
        await reader.cancel();
        break;
      }
      chunks.push(value);
      total += value.byteLength;
    }
  } catch {
    // Return partial body safely on stream errors
  }

  const combined = new Uint8Array(chunks.reduce((acc, c) => acc + c.byteLength, 0));
  let offset = 0;
  for (const c of chunks) {
    combined.set(c, offset);
    offset += c.byteLength;
  }
  return new TextDecoder("utf-8", { fatal: false }).decode(combined);
}

export interface SafeFetchResult {
  finalUrl: string;
  status: number;
  headers: Headers;
  bodyText: string;
  redirectedToHttps: boolean;
  redirectChain: string[];
}

function pinnedLookup(pinnedIp: string) {
  const family = net.isIP(pinnedIp) === 6 ? 6 : 4;
  return (
    _hostname: string,
    options: { all?: boolean },
    callback: (
      err: NodeJS.ErrnoException | null,
      address: string | Array<{ address: string; family: number }>,
      family?: number
    ) => void
  ) => {
    if (options && options.all) {
      callback(null, [{ address: pinnedIp, family }]);
    } else {
      callback(null, pinnedIp, family);
    }
  };
}

export function requestWithPinnedIp(
  targetUrl: URL,
  pinnedIp: string,
  options: {
    method: string;
    headers: Record<string, string>;
    body?: string;
    timeoutMs: number;
    maxBytes: number;
  }
): Promise<{ status: number; headers: Headers; bodyText: string }> {
  return new Promise((resolve, reject) => {
    const isHttps = targetUrl.protocol === "https:";
    const mod = isHttps ? https : http;
    let settled = false;

    const finishErr = (err: Error) => {
      if (settled) return;
      settled = true;
      reject(err);
    };

    const req = mod.request(
      targetUrl,
      {
        method: options.method,
        headers: options.headers,
        timeout: options.timeoutMs,
        lookup: pinnedLookup(pinnedIp) as unknown as typeof import("node:dns").lookup,
      },
      (res) => {
        const headers = new Headers();
        for (const [k, v] of Object.entries(res.headers)) {
          if (typeof v === "string") {
            headers.set(k, v);
          } else if (Array.isArray(v)) {
            for (const item of v) {
              headers.append(k, item);
            }
          }
        }

        if (options.method === "HEAD") {
          res.resume();
          if (!settled) {
            settled = true;
            resolve({ status: res.statusCode ?? 0, headers, bodyText: "" });
          }
          return;
        }

        const chunks: Buffer[] = [];
        let total = 0;
        let truncated = false;

        res.on("data", (chunk: Buffer) => {
          if (truncated) return;
          if (total + chunk.length > options.maxBytes) {
            const remaining = options.maxBytes - total;
            if (remaining > 0) chunks.push(chunk.subarray(0, remaining));
            truncated = true;
            res.destroy();
            return;
          }
          chunks.push(chunk);
          total += chunk.length;
        });

        const finalize = () => {
          if (settled) return;
          settled = true;
          resolve({
            status: res.statusCode ?? 0,
            headers,
            bodyText: Buffer.concat(chunks).toString("utf8"),
          });
        };

        res.on("end", finalize);
        res.on("close", finalize);
        res.on("error", () => finalize());
      }
    );

    req.on("timeout", () => {
      req.destroy(new Error("Request timed out."));
    });
    req.on("error", (err) => finishErr(err));

    if (options.body) {
      req.write(options.body);
    }
    req.end();
  });
}

export async function safeFetch(
  rawUrl: string,
  options: {
    method?: "GET" | "HEAD" | "POST";
    headers?: Record<string, string>;
    body?: string;
    timeoutMs?: number;
    maxBytes?: number;
    followRedirects?: boolean;
  } = {}
): Promise<SafeFetchResult> {
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxBytes = options.maxBytes ?? MAX_RESPONSE_BYTES;
  const followRedirects = options.followRedirects ?? true;

  let currentUrl = rawUrl;
  const redirectChain: string[] = [];
  let redirectedToHttps = false;

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const validated = await assertSafePublicUrl(currentUrl);
    const pinnedIp = validated.resolvedIps[0];
    if (!pinnedIp || isPrivateOrReservedIp(pinnedIp)) {
      throw new Error("Target IP address is in a private or reserved range.");
    }

    const res = await requestWithPinnedIp(validated.url, pinnedIp, {
      method: options.method ?? "GET",
      headers: {
        "user-agent": "TraceWard-SecurityScanner/1.0 (+self-hosted)",
        ...(options.headers ?? {}),
      },
      body: options.body,
      timeoutMs,
      maxBytes,
    });

    const isRedirect = res.status >= 300 && res.status < 400;
    const location = res.headers.get("location");

    if (isRedirect && location && followRedirects) {
      if (hop === MAX_REDIRECTS) {
        throw new Error("Exceeded maximum redirect hops.");
      }
      const nextUrl = new URL(location, validated.url).toString();
      if (validated.url.protocol === "http:" && nextUrl.startsWith("https://")) {
        redirectedToHttps = true;
      }
      redirectChain.push(nextUrl);
      currentUrl = nextUrl;
      continue;
    }

    return {
      finalUrl: validated.url.toString(),
      status: res.status,
      headers: res.headers,
      bodyText: res.bodyText,
      redirectedToHttps,
      redirectChain,
    };
  }

  throw new Error("Unexpected redirect loop.");
}
