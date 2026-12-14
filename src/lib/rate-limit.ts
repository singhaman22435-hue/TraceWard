import net from "node:net";

interface Bucket {
  timestamps: number[];
  lastAccessed: number;
}

declare global {
  var __sentinelRateLimiter: Map<string, Bucket> | undefined;
}

const MAX_BUCKETS = 50_000;

function getStore(): Map<string, Bucket> {
  if (!globalThis.__sentinelRateLimiter) {
    globalThis.__sentinelRateLimiter = new Map<string, Bucket>();
  }
  return globalThis.__sentinelRateLimiter;
}

function pruneIfNeeded(store: Map<string, Bucket>, now: number, maxWindowMs: number) {
  if (store.size < MAX_BUCKETS) return;
  for (const [key, bucket] of store.entries()) {
    if (now - bucket.lastAccessed > maxWindowMs) {
      store.delete(key);
    }
    if (store.size < MAX_BUCKETS * 0.8) break;
  }
  while (store.size >= MAX_BUCKETS) {
    const oldestKey = store.keys().next().value;
    if (!oldestKey) break;
    store.delete(oldestKey);
  }
}

export interface RateLimitResult {
  allowed: boolean;
  remaining: number;
  count: number;
  resetInMs: number;
}

export function checkSlidingWindow(
  key: string,
  limit: number,
  windowMs: number,
  increment = 1
): RateLimitResult {
  const store = getStore();
  const now = Date.now();
  const cutoff = now - windowMs;

  pruneIfNeeded(store, now, Math.max(windowMs, 10 * 60 * 1000));

  const existing = store.get(key) ?? { timestamps: [], lastAccessed: now };
  const recent = existing.timestamps.filter((ts) => ts > cutoff);

  if (recent.length + increment > limit) {
    existing.timestamps = recent;
    existing.lastAccessed = now;
    store.delete(key);
    store.set(key, existing);
    const oldest = recent[0] ?? now;
    return {
      allowed: false,
      remaining: Math.max(0, limit - recent.length),
      count: recent.length,
      resetInMs: Math.max(0, oldest + windowMs - now),
    };
  }

  for (let i = 0; i < increment; i++) {
    recent.push(now);
  }
  existing.timestamps = recent;
  existing.lastAccessed = now;
  store.delete(key);
  store.set(key, existing);

  return {
    allowed: true,
    remaining: Math.max(0, limit - recent.length),
    count: recent.length,
    resetInMs: windowMs,
  };
}

export function recordSlidingWindowHit(key: string, windowMs: number): number {
  const store = getStore();
  const now = Date.now();
  const cutoff = now - windowMs;

  pruneIfNeeded(store, now, Math.max(windowMs, 10 * 60 * 1000));

  const existing = store.get(key) ?? { timestamps: [], lastAccessed: now };
  const recent = existing.timestamps.filter((ts) => ts > cutoff);
  recent.push(now);
  existing.timestamps = recent;
  existing.lastAccessed = now;
  store.delete(key);
  store.set(key, existing);

  return recent.length;
}

export function getRateLimiterStats(): { activeBuckets: number; maxBuckets: number } {
  const store = getStore();
  return {
    activeBuckets: store.size,
    maxBuckets: MAX_BUCKETS,
  };
}

export function getClientIpFromHeaders(headers: Headers): string {
  if (process.env.TRUST_CLOUDFLARE === "1") {
    const cfIp = headers.get("cf-connecting-ip")?.trim();
    if (cfIp && net.isIP(cfIp) !== 0) {
      return cfIp.slice(0, 64);
    }
  }
  const forwarded = headers.get("x-forwarded-for");
  if (forwarded) {
    const first = forwarded.split(",")[0]?.trim();
    if (first) return first.slice(0, 64);
  }
  const realIp = headers.get("x-real-ip")?.trim();
  if (realIp) return realIp.slice(0, 64);
  return "127.0.0.1";
}
