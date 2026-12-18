import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { NextResponse } from "next/server";

declare global {
  var __sentinelGuardSecret: string | undefined;
}

export function getAuthSecret(): string {
  const envSecret = process.env.AUTH_SECRET?.trim();
  if (envSecret && envSecret.length >= 32) {
    return envSecret;
  }
  if (globalThis.__sentinelGuardSecret) {
    return globalThis.__sentinelGuardSecret;
  }

  const secretDir = path.join(process.cwd(), "data");
  const secretFile = path.join(secretDir, ".auth-secret");
  try {
    fs.mkdirSync(secretDir, { recursive: true });
    if (fs.existsSync(secretFile)) {
      const stored = fs.readFileSync(secretFile, "utf8").trim();
      if (stored.length >= 32) {
        globalThis.__sentinelGuardSecret = stored;
        return stored;
      }
    }
    const generated = crypto.randomBytes(48).toString("hex");
    fs.writeFileSync(secretFile, generated, { mode: 0o600 });
    globalThis.__sentinelGuardSecret = generated;
    return generated;
  } catch {
    const ephemeral = crypto.randomBytes(48).toString("hex");
    globalThis.__sentinelGuardSecret = ephemeral;
    return ephemeral;
  }
}

export function newId(prefix?: string): string {
  const uuid = crypto.randomUUID();
  return prefix ? `${prefix}_${uuid}` : uuid;
}

export function sha256Hex(value: string): string {
  return crypto.createHash("sha256").update(value, "utf8").digest("hex");
}

export function hmacHex(value: string): string {
  return crypto.createHmac("sha256", getAuthSecret()).update(value, "utf8").digest("hex");
}

export function safeEqualString(a: string, b: string): boolean {
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) {
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 }).toString("hex");
  return `scrypt$${salt}$${derived}`;
}

export function verifyPassword(password: string, storedHash: string): boolean {
  const parts = storedHash.split("$");
  if (parts.length !== 3 || parts[0] !== "scrypt") {
    return false;
  }
  const [, salt, expectedHex] = parts;
  if (!salt || !expectedHex) {
    return false;
  }
  try {
    const derived = crypto.scryptSync(password, salt, 64, { N: 16384, r: 8, p: 1 }).toString("hex");
    return safeEqualString(derived, expectedHex);
  } catch {
    return false;
  }
}

export function generateApiKey(): {
  rawKey: string;
  keyPrefix: string;
  keyHash: string;
} {
  const rawKey = `tw_live_${crypto.randomBytes(24).toString("base64url")}`;
  return {
    rawKey,
    keyPrefix: rawKey.slice(0, 14),
    keyHash: sha256Hex(rawKey),
  };
}

export function generateTrackingToken(): string {
  return `tw_trk_${crypto.randomBytes(16).toString("base64url")}`;
}

export function truncateStr(value: string | null | undefined, maxLen: number): string {
  if (!value) return "";
  return value.length > maxLen ? `${value.slice(0, maxLen)}…` : value;
}

export function safeJsonStringify(value: unknown, maxBytes = 4096): string {
  try {
    const serialized = JSON.stringify(value ?? {});
    if (serialized.length <= maxBytes) {
      return serialized;
    }
    return JSON.stringify({
      truncated: true,
      preview: serialized.slice(0, Math.max(0, maxBytes - 64)),
    });
  } catch {
    return "{}";
  }
}

export class HttpError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, message: string, code = "BAD_REQUEST") {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export function errorResponse(error: unknown, fallbackMessage = "Internal server error") {
  if (error instanceof HttpError) {
    return NextResponse.json(
      { error: error.message, code: error.code },
      { status: error.status }
    );
  }
  console.error("[TraceWard API Error]", error);
  return NextResponse.json(
    { error: fallbackMessage, code: "INTERNAL_ERROR" },
    { status: 500 }
  );
}

export function isSecureRequest(request: Request): boolean {
  const forwardedProto = request.headers
    .get("x-forwarded-proto")
    ?.split(",")[0]
    ?.trim()
    .toLowerCase();
  if (forwardedProto) {
    return forwardedProto === "https";
  }
  return request.url.startsWith("https://");
}

export function assertSameOrigin(request: Request): void {
  const method = request.method.toUpperCase();
  if (method === "GET" || method === "HEAD" || method === "OPTIONS") {
    return;
  }

  const secFetchSite = request.headers.get("sec-fetch-site")?.trim().toLowerCase();
  if (secFetchSite === "cross-site") {
    throw new HttpError(403, "Cross-site state-changing request rejected.", "CSRF_BLOCKED");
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
      throw new HttpError(403, "Invalid Origin header.", "CSRF_BLOCKED");
    }
    if (originHost !== host) {
      throw new HttpError(403, "Cross-origin request rejected.", "CSRF_BLOCKED");
    }
  }
}
