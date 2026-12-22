import { assertSafePublicUrl, requestWithPinnedIp, safeFetch } from "./ssrf";

export interface LoadStageResult {
  concurrency: number;
  requests: number;
  successCount: number;
  rateLimitedCount: number;
  blockedCount: number;
  errorCount: number;
  durationMs: number;
  rps: number;
  p50Ms: number;
  p95Ms: number;
  p99Ms: number;
  cacheHits: number;
  haltedByCircuitBreaker?: boolean;
}

export interface LoadBenchmarkSummary {
  targetUrl: string;
  targetPath: string;
  peakConcurrency: number;
  totalRequests: number;
  successCount: number;
  rateLimitedCount: number;
  blockedCount: number;
  errorCount: number;
  maxRps: number;
  estimatedUsers: number;
  p50Ms: number;
  p95Ms: number;
  p99Ms: number;
  cacheHitRatio: number;
  statusNote: string;
  stages: LoadStageResult[];
}

export type ProbeRequester = () => Promise<{
  status: number;
  latencyMs: number;
  cacheHit: boolean;
}>;

const ALL_STAGES: ReadonlyArray<{ concurrency: number; requests: number }> = [
  { concurrency: 5, requests: 25 },
  { concurrency: 15, requests: 45 },
  { concurrency: 30, requests: 60 },
  { concurrency: 50, requests: 70 },
];

export function percentile(sortedValues: number[], p: number): number {
  if (sortedValues.length === 0) return 0;
  const idx = Math.min(
    sortedValues.length - 1,
    Math.max(0, Math.ceil((p / 100) * sortedValues.length) - 1)
  );
  return Math.round(sortedValues[idx]);
}

/**
 * Estimates active concurrent browsing users via Little's Law:
 * assuming ~8s average think time between page/API clicks per active visitor.
 */
export function estimateConcurrentUsers(maxRps: number, thinkTimeSec = 8): number {
  if (maxRps <= 0) return 0;
  return Math.max(1, Math.round(maxRps * thinkTimeSec));
}

function isCacheHitResponse(headers: Headers): boolean {
  const cf = (headers.get("cf-cache-status") ?? "").toUpperCase();
  const vercel = (headers.get("x-vercel-cache") ?? "").toUpperCase();
  const xCache = (headers.get("x-cache") ?? "").toUpperCase();
  const age = Number(headers.get("age") ?? "0");
  return (
    cf === "HIT" ||
    vercel === "HIT" ||
    xCache.includes("HIT") ||
    (Number.isFinite(age) && age > 0)
  );
}

export function diagnoseCapacityBottleneck(params: {
  maxRps: number;
  estimatedUsers: number;
  p95Ms: number;
  rateLimitedCount: number;
  blockedCount: number;
  errorCount: number;
  totalRequests: number;
  cacheHitRatio: number;
  circuitBroken: boolean;
  peakConcurrency: number;
}): string {
  const errPct = params.totalRequests > 0 ? (params.errorCount / params.totalRequests) * 100 : 0;
  const rlPct = params.totalRequests > 0 ? (params.rateLimitedCount / params.totalRequests) * 100 : 0;
  const blockedPct = params.totalRequests > 0 ? (params.blockedCount / params.totalRequests) * 100 : 0;

  if (blockedPct >= 30 && errPct < 15) {
    return `Edge WAF / bot protection blocked ${Math.round(blockedPct)}% of automated cloud probes (HTTP 401/403) at ${params.peakConcurrency} concurrent workers. Your firewall is actively blocking bots — allowlist TraceWard or run the Local CLI Runner against your origin/staging URL to measure backend RPS.`;
  }
  if (errPct >= 15) {
    return `Server saturated near ${params.peakConcurrency} concurrent connections (${Math.round(errPct)}% 5xx/timeout errors). Add horizontal scaling, DB pooling, or edge caching before launching big campaigns.`;
  }
  if (rlPct >= 10) {
    return `Upstream WAF/rate limiter throttled ${Math.round(rlPct)}% of burst requests (${params.rateLimitedCount} HTTP 429s) at ${params.peakConcurrency} concurrent users — normal DDoS protection is active.`;
  }
  if (params.circuitBroken || params.p95Ms >= 1800) {
    return `Latency climbed to p95 ${params.p95Ms}ms under ${params.peakConcurrency} concurrent workers (~${params.estimatedUsers.toLocaleString()} active users ceiling). Enable CDN caching or optimize slow DB queries.`;
  }
  if (params.cacheHitRatio >= 60) {
    return `Strong edge cache performance (${params.cacheHitRatio}% cached, p95 ${params.p95Ms}ms at ${params.peakConcurrency} concurrent). Estimated to sustain ~${params.estimatedUsers.toLocaleString()} concurrent browsing users cleanly.`;
  }
  return `Stable up to ${params.maxRps} req/s (p95 ${params.p95Ms}ms, ~${params.estimatedUsers.toLocaleString()} concurrent browsing users). Adding Cloudflare/CDN caching can multiply this capacity 5–10x.`;
}

export async function runSafeStepRampBenchmark(params: {
  baseUrl: string;
  targetPath?: string;
  maxConcurrency?: 15 | 30 | 50;
  requester?: ProbeRequester;
}): Promise<LoadBenchmarkSummary> {
  const maxConc = params.maxConcurrency ?? 50;
  const cleanPath = (params.targetPath?.trim() || "/").startsWith("/")
    ? params.targetPath?.trim() || "/"
    : `/${params.targetPath?.trim()}`;

  const parsedBase = new URL(params.baseUrl);
  const initialTargetUrl = new URL(cleanPath, parsedBase.origin).toString();

  let requester = params.requester;
  let finalUrlStr = initialTargetUrl;

  if (!requester) {
    // Warm up once via safeFetch to resolve redirects cleanly and validate SSRF on final destination
    const warmup = await safeFetch(initialTargetUrl, {
      method: "GET",
      timeoutMs: 6000,
      maxBytes: 16 * 1024,
      followRedirects: true,
    });
    finalUrlStr = warmup.finalUrl;
    const validatedFinal = await assertSafePublicUrl(finalUrlStr);
    const pinnedIp = validatedFinal.resolvedIps[0];
    if (!pinnedIp) {
      throw new Error("Could not resolve target IP for benchmark.");
    }
    const targetUrlObj = validatedFinal.url;

    requester = async () => {
      const start = performance.now();
      try {
        const res = await requestWithPinnedIp(targetUrlObj, pinnedIp, {
          method: "GET",
          headers: {
            "user-agent": "TraceWard-CapacityCheck/1.0 (+owner-verified)",
            accept: "text/html,application/json,*/*",
          },
          timeoutMs: 6000,
          maxBytes: 32 * 1024,
        });
        return {
          status: res.status,
          latencyMs: Math.max(1, Math.round(performance.now() - start)),
          cacheHit: isCacheHitResponse(res.headers),
        };
      } catch {
        return {
          status: 0,
          latencyMs: Math.max(1, Math.round(performance.now() - start)),
          cacheHit: false,
        };
      }
    };
  }

  const activeStages = ALL_STAGES.filter((s) => s.concurrency <= maxConc);
  const stageResults: LoadStageResult[] = [];
  const allLatencies: number[] = [];

  let totalRequests = 0;
  let totalSuccess = 0;
  let totalRateLimited = 0;
  let totalBlocked = 0;
  let totalErrors = 0;
  let totalCacheHits = 0;
  let maxStableRps = 0;
  let peakReached = 0;
  let circuitBroken = false;

  for (const stage of activeStages) {
    const latencies: number[] = [];
    let successCount = 0;
    let rateLimitedCount = 0;
    let blockedCount = 0;
    let errorCount = 0;
    let cacheHits = 0;
    let cursor = 0;

    const stageStart = performance.now();
    const workers = Array.from({ length: stage.concurrency }, async () => {
      while (true) {
        const idx = cursor++;
        if (idx >= stage.requests) break;
        const r = await requester!();
        latencies.push(r.latencyMs);
        allLatencies.push(r.latencyMs);
        if (r.cacheHit) cacheHits++;
        if (r.status >= 200 && r.status < 400) {
          successCount++;
        } else if (r.status === 429) {
          rateLimitedCount++;
        } else if (r.status === 401 || r.status === 403) {
          blockedCount++;
        } else {
          errorCount++;
        }
      }
    });

    await Promise.all(workers);
    const stageDurationMs = Math.max(1, Math.round(performance.now() - stageStart));
    const sorted = [...latencies].sort((a, b) => a - b);
    const p50Ms = percentile(sorted, 50);
    const p95Ms = percentile(sorted, 95);
    const p99Ms = percentile(sorted, 99);
    const rps = Math.max(1, Math.round((stage.requests / stageDurationMs) * 1000));

    totalRequests += stage.requests;
    totalSuccess += successCount;
    totalRateLimited += rateLimitedCount;
    totalBlocked += blockedCount;
    totalErrors += errorCount;
    totalCacheHits += cacheHits;
    peakReached = stage.concurrency;

    const errRatio = errorCount / stage.requests;
    const rlRatio = rateLimitedCount / stage.requests;
    const blockedRatio = blockedCount / stage.requests;
    const shouldBreak = errRatio >= 0.15 || rlRatio >= 0.3 || blockedRatio >= 0.3 || p95Ms >= 2500;

    if (!shouldBreak && rps > maxStableRps) {
      maxStableRps = rps;
    }

    stageResults.push({
      concurrency: stage.concurrency,
      requests: stage.requests,
      successCount,
      rateLimitedCount,
      blockedCount,
      errorCount,
      durationMs: stageDurationMs,
      rps,
      p50Ms,
      p95Ms,
      p99Ms,
      cacheHits,
      haltedByCircuitBreaker: shouldBreak,
    });

    if (shouldBreak) {
      circuitBroken = true;
      break;
    }
  }

  // Fallback RPS if even stage 1 tripped thresholds
  if (maxStableRps === 0 && stageResults.length > 0) {
    maxStableRps = Math.max(1, Math.round((totalSuccess / Math.max(1, stageResults.reduce((s, r) => s + r.durationMs, 0))) * 1000));
  }

  const allSorted = [...allLatencies].sort((a, b) => a - b);
  const p50Ms = percentile(allSorted, 50);
  const p95Ms = percentile(allSorted, 95);
  const p99Ms = percentile(allSorted, 99);
  const cacheHitRatio = totalRequests > 0 ? Math.round((totalCacheHits / totalRequests) * 100) : 0;
  const estimatedUsers = estimateConcurrentUsers(maxStableRps);

  const statusNote = diagnoseCapacityBottleneck({
    maxRps: maxStableRps,
    estimatedUsers,
    p95Ms,
    rateLimitedCount: totalRateLimited,
    blockedCount: totalBlocked,
    errorCount: totalErrors,
    totalRequests,
    cacheHitRatio,
    circuitBroken,
    peakConcurrency: peakReached,
  });

  return {
    targetUrl: finalUrlStr,
    targetPath: cleanPath,
    peakConcurrency: peakReached,
    totalRequests,
    successCount: totalSuccess,
    rateLimitedCount: totalRateLimited,
    blockedCount: totalBlocked,
    errorCount: totalErrors,
    maxRps: maxStableRps,
    estimatedUsers,
    p50Ms,
    p95Ms,
    p99Ms,
    cacheHitRatio,
    statusNote,
    stages: stageResults,
  };
}
