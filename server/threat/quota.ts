// Shared AbuseIPDB quota state.
//
// The free tier allows 1000 /check requests/day. When the API answers 429 (or
// 403 / quota error) every caller — the /api/ipinfo proxy and the background
// enrichment worker — must back off for a while instead of hammering it.
// State is process-wide and exposed through /api/collector for the UI banner.

export const ABUSE_BACKOFF_MS = 30 * 60_000;

export const abuseQuota: {
  exhaustedAt: number | null;
  retryAt: number | null;
  lastError: string | null;
} = { exhaustedAt: null, retryAt: null, lastError: null };

export function abuseQuotaExhausted(): boolean {
  if (!abuseQuota.retryAt) return false;
  if (Date.now() >= abuseQuota.retryAt) {
    abuseQuota.exhaustedAt = null;
    abuseQuota.retryAt = null;
    abuseQuota.lastError = null;
    return false;
  }
  return true;
}

export function markAbuseExhausted(reason: string) {
  const now = Date.now();
  abuseQuota.exhaustedAt = now;
  abuseQuota.retryAt = now + ABUSE_BACKOFF_MS;
  abuseQuota.lastError = reason;
}

/** Test helper — reset the backoff so tests don't leak state into each other. */
export function resetAbuseQuota() {
  abuseQuota.exhaustedAt = null;
  abuseQuota.retryAt = null;
  abuseQuota.lastError = null;
}
