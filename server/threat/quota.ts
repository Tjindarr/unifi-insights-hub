// Shared AbuseIPDB quota state.
//
// Two independent daily buckets exist on every plan (Individual/Free):
//   - /check       1,000 requests/day (per IP)
//   - /check-block   100 requests/day (per /24; wider blocks are paid)
//
// Every metered response carries X-RateLimit-Limit / -Remaining / -Reset
// (Unix seconds); a 429 carries Retry-After (seconds). We track the real
// remaining quota from headers so the worker stops cleanly *before* the
// limit (instead of waiting for a 429), and honour Retry-After when it does.

export const DEFAULT_BACKOFF_MS = 30 * 60_000;

export type QuotaBucket = {
  /** Daily limit from X-RateLimit-Limit (null until the first response). */
  limit: number | null;
  /** Requests left today from X-RateLimit-Remaining. */
  remaining: number | null;
  /** Next reset, ms epoch, from X-RateLimit-Reset. */
  resetAt: number | null;
  /** Local backoff deadline (ms epoch) — no requests before this. */
  retryAt: number | null;
  lastError: string | null;
};

export const abuseQuota: QuotaBucket = {
  limit: null,
  remaining: null,
  resetAt: null,
  retryAt: null,
  lastError: null,
};

export const abuseBlockQuota: QuotaBucket = {
  limit: null,
  remaining: null,
  resetAt: null,
  retryAt: null,
  lastError: null,
};

/** True when the bucket must not be called right now. */
export function bucketExhausted(q: QuotaBucket): boolean {
  const now = Date.now();

  if (q.retryAt != null && now >= q.retryAt) {
    q.retryAt = null;
    q.lastError = null;
  }
  if (q.resetAt != null && now >= q.resetAt) {
    // New UTC day — yesterday's remaining counter no longer applies.
    q.resetAt = null;
    q.retryAt = null;
    q.lastError = null;
    q.remaining = q.limit ?? null;
  }
  if (q.retryAt != null && now < q.retryAt) return true;
  return q.remaining != null && q.remaining <= 0;
}

export function abuseQuotaExhausted(): boolean {
  return bucketExhausted(abuseQuota);
}

export function checkBlockQuotaExhausted(): boolean {
  return bucketExhausted(abuseBlockQuota);
}

function numHeader(headers: Headers | undefined, name: string): number | null {
  const raw = headers?.get(name);
  if (raw == null || raw === "") return null;
  const n = Number(raw);
  return Number.isFinite(n) ? n : null;
}

/**
 * Update a bucket from AbuseIPDB's X-RateLimit-* headers. Reset is a Unix
 * timestamp in seconds; tolerate milliseconds too.
 */
export function updateQuotaFromHeaders(q: QuotaBucket, headers: Headers | undefined, now = Date.now()) {
  if (!headers) return;
  const limit = numHeader(headers, "x-ratelimit-limit");
  const remaining = numHeader(headers, "x-ratelimit-remaining");
  const resetRaw = numHeader(headers, "x-ratelimit-reset");
  if (limit != null) q.limit = limit;
  if (remaining != null) q.remaining = remaining;
  if (resetRaw != null) {
    q.resetAt = resetRaw > 1e12 ? resetRaw : resetRaw * 1000;
  }
  if (q.remaining != null && q.remaining <= 0) {
    q.retryAt = q.resetAt ?? now + DEFAULT_BACKOFF_MS;
    q.lastError ??= "Daily API quota exhausted";
  }
}

/** Mark a bucket as rate-limited / exhausted and back off. */
export function markRateLimited(
  q: QuotaBucket,
  reason: string,
  retryAfterHeader?: string | null,
  now = Date.now(),
) {
  const retrySec = retryAfterHeader != null && retryAfterHeader !== "" ? Number(retryAfterHeader) : NaN;
  let retryAt: number;
  if (Number.isFinite(retrySec) && retrySec > 0) {
    retryAt = now + retrySec * 1000;
  } else if (q.resetAt != null && q.resetAt > now) {
    retryAt = q.resetAt;
  } else {
    retryAt = now + DEFAULT_BACKOFF_MS;
  }
  q.retryAt = retryAt;
  if (q.resetAt == null || q.resetAt < retryAt) q.resetAt = retryAt;
  q.remaining = 0;
  q.lastError = reason;
}

export function markAbuseExhausted(reason: string) {
  markRateLimited(abuseQuota, reason);
}

export function quotaSnapshot(q: QuotaBucket) {
  // Normalise expired windows before reporting so the UI shows today's state.
  bucketExhausted(q);
  return {
    limit: q.limit,
    remaining: q.remaining,
    resetAt: q.resetAt,
    retryAt: q.retryAt,
    lastError: q.lastError,
  };
}

/** Test helper — reset all backoff state so tests don't leak into each other. */
export function resetAbuseQuota() {
  for (const q of [abuseQuota, abuseBlockQuota]) {
    q.limit = null;
    q.remaining = null;
    q.resetAt = null;
    q.retryAt = null;
    q.lastError = null;
  }
}
