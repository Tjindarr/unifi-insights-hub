// Background enrichment worker.
//
// External IPs that show up in firewall_events get their GeoIP (ip-api.com)
// and — when blocked and not already covered by a local blocklist feed — an
// AbuseIPDB confidence score without anyone needing to open the Firewall page.
//
// Guard rails:
//   - GeoIP: ip-api.com/batch, max 2 batches (200 IPs) per run, cached
//     `cacheTtlDays` (default 30 days)
//   - AbuseIPDB only for external IPs seen as a blocked source (outbound
//     ALLOW destinations are geo-only, so enabling allow-policy logging cannot
//     flood the quota). Queue priority: most blocked hits first, then recency.
//   - AbuseIPDB /check: local hourly budget (`autoEnrichMaxPerHour`, default
//     40 ≈ 960/day) capped further by the real X-RateLimit-Remaining header;
//     429/403 honour Retry-After
//   - AbuseIPDB /check-block: free 100 calls/day, one per /24, used when ≥2
//     queued IPs share a /24 (separate quota from /check; capped by
//     `checkBlockPerDay` and X-RateLimit headers)
//   - IPs matched by a local feed skip AbuseIPDB entirely
//   - Disabled with threatIntel.autoEnrich = false

import type Database from "better-sqlite3";
import { reverse as dnsReverse } from "node:dns/promises";

import type { ThreatIntelSettings } from "../config.ts";
import { isPrivateIp } from "../export/firewall-log.ts";
import { buildKnownMatcher } from "../db/known.ts";
import {
  abuseBlockQuota,
  abuseQuota,
  abuseQuotaExhausted,
  checkBlockQuotaExhausted,
  markRateLimited,
  quotaSnapshot,
  updateQuotaFromHeaders,
} from "./quota.ts";

const LOOKBACK_MS = 30 * 24 * 60 * 60 * 1000;
const GEO_BATCH = 100;
const MAX_GEO_PER_RUN = 200;
const ABUSE_MAX_AGE_DAYS = 90;
const BLOCK_MAX_AGE_DAYS = 30; // free /check-block plan limit

export type EnrichmentStatus = {
  enabled: boolean;
  running: boolean;
  abuseEnabled: boolean;
  quotaExhausted: boolean;
  pendingGeo: number;
  pendingAbuse: number;
  lookupsLastHour: number;
  maxPerHour: number;
  lastRunAt: number | null;
  lastError: string | null;
  totalGeo: number;
  totalAbuse: number;
  cacheTtlDays: number;
  checkBlockPerDay: number;
  checkBlockUnsupported: boolean;
  checkQuota: ReturnType<typeof quotaSnapshot>;
  blockQuota: ReturnType<typeof quotaSnapshot>;
};

type WorkerOpts = {
  db: Database.Database;
  getConfig: () => ThreatIntelSettings;
  threatFeeds: { lookup: (ip: string) => string[] | null };
  intervalMs?: number;
  initialDelayMs?: number;
  fetchFn?: typeof fetch;
  resolveAbuseKey?: () => string;
  reverseDns?: (ip: string) => Promise<string | null>;
  logger?: { info: (msg: string) => void; warn: (msg: string) => void };
};

type Candidate = { ip: string; hits: number; blockedHits: number; lastSeen: number };
type EnrichRow =
  | { geo_fetched_at: number | null; abuse_fetched_at: number | null; meta_fetched_at?: number | null }
  | undefined;

async function defaultReverseDns(ip: string): Promise<string | null> {
  try {
    const names = await Promise.race([
      dnsReverse(ip),
      new Promise<string[]>((_, reject) =>
        setTimeout(() => reject(Object.assign(new Error("timeout"), { code: "ETIMEOUT" })), 1500).unref?.(),
      ),
    ]);
    return names.length ? names[0].replace(/\.$/, "") : "";
  } catch (err) {
    const code = (err as { code?: string } | null)?.code;
    if (code === "ENOTFOUND" || code === "ENODATA") return "";
    return null; // transient (timeout/servfail) — retry next run
  }
}

function cidr24(ip: string): string | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!m) return null;
  if ([m[1], m[2], m[3], m[4]].some((x) => Number(x) > 255)) return null;
  return `${m[1]}.${m[2]}.${m[3]}.0/24`;
}

export class EnrichmentWorker {
  private db: Database.Database;
  private getConfig: () => ThreatIntelSettings;
  private threatFeeds: { lookup: (ip: string) => string[] | null };
  private intervalMs: number;
  private initialDelayMs: number;
  private fetchFn: typeof fetch;
  private resolveAbuseKey: () => string;
  private reverseDns: (ip: string) => Promise<string | null>;
  private logger: { info: (msg: string) => void; warn: (msg: string) => void };

  private timer: NodeJS.Timeout | null = null;
  private initialTimer: NodeJS.Timeout | null = null;
  private ticking = false;
  /** Timestamps (ms) of AbuseIPDB /check requests in the last hour. */
  private abuseTimes: number[] = [];
  /** Local per-UTC-day guard for /check-block calls. */
  private blockCallsToday = 0;
  private blockDayKey = "";
  /** Set when /check-block returns 402/422 (plan doesn't allow it). */
  private blockUnsupported = false;

  private stats = {
    pendingGeo: 0,
    pendingAbuse: 0,
    lastRunAt: null as number | null,
    lastError: null as string | null,
    totalGeo: 0,
    totalAbuse: 0,
  };

  private selEnrich: ReturnType<Database.Database["prepare"]>;
  private upsertGeo: ReturnType<Database.Database["prepare"]>;
  private upsertAbuse: ReturnType<Database.Database["prepare"]>;

  constructor(opts: WorkerOpts) {
    this.db = opts.db;
    this.getConfig = opts.getConfig;
    this.threatFeeds = opts.threatFeeds;
    this.intervalMs = opts.intervalMs ?? 60_000;
    this.initialDelayMs = opts.initialDelayMs ?? 15_000;
    this.fetchFn = opts.fetchFn ?? fetch;
    this.reverseDns = opts.reverseDns ?? defaultReverseDns;
    this.resolveAbuseKey = opts.resolveAbuseKey ?? (() => {
      const ti = this.getConfig();
      return ti.abuseIpdbKey || process.env.ABUSEIPDB_KEY || process.env.ABUSEIPDB_API_KEY || "";
    });
    this.logger = opts.logger ?? { info: () => {}, warn: (m) => console.warn(m) };

    this.selEnrich = this.db.prepare(
      "SELECT geo_fetched_at, abuse_fetched_at, meta_fetched_at FROM ip_enrichment WHERE ip = ?",
    );
    this.upsertGeo = this.db.prepare(`
      INSERT INTO ip_enrichment (ip, country, cc, city, isp, geo_fetched_at, asn, org, ptr, meta_fetched_at)
      VALUES (@ip, @country, @cc, @city, @isp, @at, @asn, @org, @ptr, @at)
      ON CONFLICT(ip) DO UPDATE SET
        country = excluded.country, cc = excluded.cc, city = excluded.city,
        isp = excluded.isp, geo_fetched_at = excluded.geo_fetched_at,
        asn = COALESCE(excluded.asn, ip_enrichment.asn),
        org = COALESCE(excluded.org, ip_enrichment.org),
        ptr = COALESCE(excluded.ptr, ip_enrichment.ptr),
        meta_fetched_at = excluded.meta_fetched_at
    `);
    this.upsertAbuse = this.db.prepare(`
      INSERT INTO ip_enrichment (ip, abuse_score, abuse_reports, abuse_fetched_at)
      VALUES (@ip, @score, @reports, @at)
      ON CONFLICT(ip) DO UPDATE SET
        abuse_score = excluded.abuse_score,
        abuse_reports = excluded.abuse_reports,
        abuse_fetched_at = excluded.abuse_fetched_at
    `);
  }

  start(): void {
    if (this.timer) return;
    this.timer = setInterval(() => { void this.tick(); }, this.intervalMs);
    this.initialTimer = setTimeout(() => { void this.tick(); }, this.initialDelayMs);
    this.initialTimer.unref?.();
  }

  stop(): void {
    if (this.timer) clearInterval(this.timer);
    if (this.initialTimer) clearTimeout(this.initialTimer);
    this.timer = null;
    this.initialTimer = null;
  }

  status(): EnrichmentStatus {
    const ti = this.getConfig();
    return {
      enabled: !!ti.autoEnrich,
      running: this.ticking,
      abuseEnabled: !!this.resolveAbuseKey(),
      quotaExhausted: abuseQuotaExhausted(),
      ...this.stats,
      lookupsLastHour: this.recentAbuseCount(),
      maxPerHour: Math.max(0, Math.floor(Number(ti.autoEnrichMaxPerHour) || 0)),
      cacheTtlDays: Math.max(1, Math.floor(Number(ti.cacheTtlDays) || 30)),
      checkBlockPerDay: Math.max(0, Math.floor(Number(ti.checkBlockPerDay ?? 100) || 0)),
      checkBlockUnsupported: this.blockUnsupported,
      checkQuota: quotaSnapshot(abuseQuota),
      blockQuota: quotaSnapshot(abuseBlockQuota),
    };
  }

  /** One pass over the enrichment queue. Returns how many IPs were enriched. */
  async tick(): Promise<{ geo: number; abuse: number }> {
    const ti = this.getConfig();
    if (!ti.autoEnrich) {
      this.stats.pendingGeo = 0;
      this.stats.pendingAbuse = 0;
      return { geo: 0, abuse: 0 };
    }
    if (this.ticking) return { geo: 0, abuse: 0 };
    this.ticking = true;
    try {
      const now = Date.now();
      const ttlDays = Math.max(1, Math.floor(Number(ti.cacheTtlDays) || 30));
      const ttlMs = ttlDays * 24 * 60 * 60 * 1000;
      const candidates = this.candidates(now);
      const geoQueue: string[] = [];
      const abuseQueue: Candidate[] = [];
      const abuseKey = this.resolveAbuseKey();
      const known = buildKnownMatcher(this.db);

      for (const c of candidates) {
        if (known.matchIp(c.ip)) continue; // trusted — never enriched or counted
        const row = this.selEnrich.get(c.ip) as EnrichRow;
        if (now - (row?.geo_fetched_at ?? 0) > ttlMs || row?.meta_fetched_at == null) {
          geoQueue.push(c.ip);
        }
        if (abuseKey && c.blockedHits > 0 && now - (row?.abuse_fetched_at ?? 0) > ttlMs) {
          // Feed hits never need an AbuseIPDB lookup; the export/UI report the
          // feed sources directly.
          if (!this.threatFeeds.lookup(c.ip)?.length) abuseQueue.push(c);
        }
      }
      // Priority: most blocked hits first, then most recent, then total hits.
      abuseQueue.sort(
        (a, b) => b.blockedHits - a.blockedHits || b.lastSeen - a.lastSeen || b.hits - a.hits,
      );
      const byIp = new Map(candidates.map((c) => [c.ip, c]));
      geoQueue.sort((a, b) => (byIp.get(b)?.lastSeen ?? 0) - (byIp.get(a)?.lastSeen ?? 0));
      this.stats.pendingGeo = geoQueue.length;
      this.stats.pendingAbuse = abuseQueue.length;

      const geo = await this.enrichGeo(geoQueue.slice(0, MAX_GEO_PER_RUN), now);
      const abuse = await this.enrichAbuse(abuseQueue, abuseKey, ti, now);
      this.stats.totalGeo += geo.fetched;
      this.stats.totalAbuse += abuse.fetched;
      this.stats.pendingGeo = Math.max(0, geoQueue.length - geo.attempted);
      this.stats.pendingAbuse = Math.max(0, abuseQueue.length - abuse.attempted);
      this.stats.lastRunAt = Date.now();
      this.stats.lastError = geo.error ?? abuse.error ?? null;
      if (geo.fetched || abuse.fetched) {
        this.logger.info(`[enrich] geo ${geo.fetched}, abuse ${abuse.fetched}`);
      }
      return { geo: geo.fetched, abuse: abuse.fetched };
    } catch (err) {
      this.stats.lastError = err instanceof Error ? err.message : String(err);
      this.logger.warn(`[enrich] tick failed: ${this.stats.lastError}`);
      return { geo: 0, abuse: 0 };
    } finally {
      this.ticking = false;
      this.stats.lastRunAt = this.stats.lastRunAt ?? Date.now();
    }
  }

  private candidates(now: number): Candidate[] {
    const since = now - LOOKBACK_MS;
    const rows = this.db
      .prepare(`
        SELECT ip,
               COUNT(*) AS hits,
               SUM(blocked) AS blockedHits,
               MAX(last) AS lastSeen
        FROM (
          -- External sources hitting the router / LAN.
          SELECT src_ip AS ip, time AS last,
                 CASE WHEN lower(coalesce(action,'')) IN ('block','deny','drop','reject','failure')
                      THEN 1 ELSE 0 END AS blocked
            FROM firewall_events
           WHERE src_ip IS NOT NULL AND time >= @since
          UNION ALL
          -- Destinations of outbound LAN traffic (src is private), e.g. ALLOW
          -- logs for a client talking to an external host. This avoids treating
          -- our own WAN address (dst of WAN_LOCAL denies) as a threat source.
          SELECT dst_ip AS ip, time AS last, 0 AS blocked
            FROM firewall_events
           WHERE dst_ip IS NOT NULL AND time >= @since
             AND src_ip IS NOT NULL AND (
               src_ip GLOB '10.*' OR src_ip GLOB '192.168.*'
               OR src_ip GLOB '172.1[6-9].*' OR src_ip GLOB '172.2[0-9].*'
               OR src_ip GLOB '172.3[01].*' OR src_ip GLOB '127.*'
             )
        )
        WHERE ip NOT GLOB '*:*'
        GROUP BY ip
        ORDER BY blockedHits DESC, lastSeen DESC
        LIMIT 2000
      `)
      .all({ since }) as Candidate[];
    return rows
      .filter((r) => r.ip && !isPrivateIp(r.ip))
      .map((r) => ({
        ip: r.ip,
        hits: Number(r.hits) || 0,
        blockedHits: Number(r.blockedHits) || 0,
        lastSeen: Number(r.lastSeen) || 0,
      }));
  }

  private recentAbuseCount(now = Date.now()): number {
    const cutoff = now - 60 * 60_000;
    this.abuseTimes = this.abuseTimes.filter((t) => t >= cutoff);
    return this.abuseTimes.length;
  }

  private rollBlockDay(now: number) {
    const key = new Date(now).toISOString().slice(0, 10);
    if (key !== this.blockDayKey) {
      this.blockDayKey = key;
      this.blockCallsToday = 0;
    }
  }

  private async enrichGeo(
    ips: string[],
    now: number,
  ): Promise<{ fetched: number; attempted: number; error: string | null }> {
    let fetched = 0;
    let attempted = 0;
    let error: string | null = null;
    for (let i = 0; i < ips.length; i += GEO_BATCH) {
      const batch = ips.slice(i, i + GEO_BATCH);
      if (!batch.length) break;
      attempted += batch.length;
      try {
        const r = await this.fetchFn(
          "http://ip-api.com/batch?fields=status,country,countryCode,city,isp,org,as,query",
          {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(batch.map((q) => ({ query: q }))),
          },
        );
        if (!r.ok) {
          error = `ip-api batch HTTP ${r.status}`;
          break;
        }
        const arr = (await r.json()) as Array<Record<string, unknown>>;
        const byQuery = new Map<string, Record<string, unknown>>();
        for (const it of arr) {
          const q = it?.query as string | undefined;
          if (q) byQuery.set(q, it);
        }
        for (let j = 0; j < batch.length; j += 25) {
          const chunk = batch.slice(j, j + 25);
          const ptrs = await Promise.all(chunk.map((ip) => this.reverseDns(ip).catch(() => null)));
          chunk.forEach((q, idx) => {
            const it = byQuery.get(q);
            if (!it) return;
            this.upsertGeo.run({
              ip: q,
              country: (it.country as string | undefined) ?? null,
              cc: (it.countryCode as string | undefined) ?? null,
              city: (it.city as string | undefined) ?? null,
              isp: (it.isp as string | undefined) ?? null,
              asn: (it.as as string | undefined) ?? null,
              org: (it.org as string | undefined) ?? null,
              ptr: ptrs[idx],
              at: now,
            });
            fetched += 1;
          });
        }
      } catch (err) {
        error = err instanceof Error ? err.message : String(err);
        break;
      }
    }
    return { fetched, attempted, error };
  }

  private async enrichAbuse(
    queue: Candidate[],
    abuseKey: string,
    ti: ThreatIntelSettings,
    now: number,
  ): Promise<{ fetched: number; attempted: number; error: string | null }> {
    if (!queue.length || !abuseKey) return { fetched: 0, attempted: 0, error: null };
    let fetched = 0;
    let attempted = 0;
    let error: string | null = null;
    let remainingQueue = queue;

    // ---- 1) /check-block for /24s with >= 2 queued IPs (separate quota) ----
    const maxBlocks = Math.max(0, Math.floor(Number(ti.checkBlockPerDay ?? 100) || 0));
    if (maxBlocks > 0 && !this.blockUnsupported) {
      this.rollBlockDay(now);
      const groups = new Map<string, Candidate[]>();
      for (const c of queue) {
        const net = cidr24(c.ip);
        if (!net) continue;
        const arr = groups.get(net);
        if (arr) arr.push(c);
        else groups.set(net, [c]);
      }
      const blocks = [...groups.entries()]
        .filter(([, ips]) => ips.length >= 2)
        .sort((a, b) => {
          const sa = a[1].reduce((n, c) => n + c.blockedHits, 0);
          const sb = b[1].reduce((n, c) => n + c.blockedHits, 0);
          return sb - sa || b[1].length - a[1].length;
        });

      for (const [network, ips] of blocks) {
        if (this.blockCallsToday >= maxBlocks) break;
        if (checkBlockQuotaExhausted()) {
          error = error ?? abuseBlockQuota.lastError;
          break;
        }
        this.blockCallsToday += 1;
        try {
          const r = await this.fetchFn(
            `https://api.abuseipdb.com/api/v2/check-block?network=${encodeURIComponent(network)}&maxAgeInDays=${BLOCK_MAX_AGE_DAYS}`,
            { headers: { Key: abuseKey, Accept: "application/json" } },
          );
          updateQuotaFromHeaders(abuseBlockQuota, r.headers);
          if (r.status === 429) {
            markRateLimited(
              abuseBlockQuota,
              "AbuseIPDB check-block quota exhausted (HTTP 429)",
              r.headers.get("retry-after"),
            );
            error = abuseBlockQuota.lastError;
            break;
          }
          if (r.status === 402 || r.status === 422) {
            this.blockUnsupported = true;
            error = `AbuseIPDB check-block not permitted (HTTP ${r.status})`;
            this.logger.warn(`[enrich] ${error}; disabling check-block`);
            break;
          }
          if (r.status === 403) {
            markRateLimited(
              abuseBlockQuota,
              `AbuseIPDB check-block blocked (HTTP ${r.status})`,
              r.headers.get("retry-after"),
            );
            error = abuseBlockQuota.lastError;
            break;
          }
          if (!r.ok) {
            error = `AbuseIPDB check-block HTTP ${r.status}`;
            continue;
          }
          const j = (await r.json()) as {
            data?: {
              reportedAddress?: Array<{
                ipAddress?: string;
                abuseConfidenceScore?: number;
                numReports?: number;
              }>;
            };
            errors?: Array<{ detail?: string }>;
          };
          if (j.errors && j.errors.length) {
            const detail = j.errors[0]?.detail ?? "AbuseIPDB check-block error";
            if (/quota|limit|exceed/i.test(detail)) {
              markRateLimited(abuseBlockQuota, detail);
              error = detail;
              break;
            }
            error = detail;
            continue;
          }
          const reported = new Map<string, { score: number; reports: number }>();
          for (const a of j.data?.reportedAddress ?? []) {
            if (!a?.ipAddress) continue;
            reported.set(String(a.ipAddress), {
              score: Number(a.abuseConfidenceScore) || 0,
              reports: Number(a.numReports) || 0,
            });
          }
          // The block response lists every reported address inside the /24 for
          // the last 30 days; addresses not listed had no reports → score 0.
          for (const c of ips) {
            const hit = reported.get(c.ip);
            this.upsertAbuse.run({
              ip: c.ip,
              score: hit?.score ?? 0,
              reports: hit?.reports ?? 0,
              at: now,
            });
            fetched += 1;
            attempted += 1;
          }
          const resolved = new Set(ips.map((c) => c.ip));
          remainingQueue = remainingQueue.filter((c) => !resolved.has(c.ip));
        } catch (err) {
          error = err instanceof Error ? err.message : String(err);
        }
      }
    }

    if (!remainingQueue.length) return { fetched, attempted, error };

    // ---- 2) per-IP /check, hourly budget + remaining daily header ----
    if (abuseQuotaExhausted()) {
      return { fetched, attempted, error: error ?? abuseQuota.lastError };
    }
    const maxPerHour = Math.max(0, Math.floor(Number(ti.autoEnrichMaxPerHour) || 0));
    let budget = Math.max(0, maxPerHour - this.recentAbuseCount(now));
    if (abuseQuota.remaining != null) budget = Math.min(budget, Math.max(0, abuseQuota.remaining));
    if (budget <= 0) return { fetched, attempted, error };

    let checkAttempts = 0;
    for (const c of remainingQueue) {
      if (checkAttempts >= budget) break;
      if (abuseQuotaExhausted()) {
        error = error ?? abuseQuota.lastError;
        break;
      }
      checkAttempts += 1;
      attempted += 1;
      this.abuseTimes.push(now);
      try {
        const r = await this.fetchFn(
          `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(c.ip)}&maxAgeInDays=${ABUSE_MAX_AGE_DAYS}`,
          { headers: { Key: abuseKey, Accept: "application/json" } },
        );
        updateQuotaFromHeaders(abuseQuota, r.headers);
        if (r.status === 429) {
          markRateLimited(
            abuseQuota,
            "AbuseIPDB daily quota exhausted (HTTP 429)",
            r.headers.get("retry-after"),
          );
          error = abuseQuota.lastError;
          break;
        }
        if (r.status === 403) {
          markRateLimited(
            abuseQuota,
            `AbuseIPDB request blocked (HTTP ${r.status})`,
            r.headers.get("retry-after"),
          );
          error = abuseQuota.lastError;
          break;
        }
        if (!r.ok) {
          error = `AbuseIPDB HTTP ${r.status}`;
          continue;
        }
        const j = (await r.json()) as {
          data?: { abuseConfidenceScore?: number; totalReports?: number };
          errors?: Array<{ detail?: string }>;
        };
        if (j.errors && j.errors.length) {
          const detail = j.errors[0]?.detail ?? "AbuseIPDB error";
          if (/quota|limit|exceed/i.test(detail)) {
            markRateLimited(abuseQuota, detail);
            error = detail;
            break;
          }
          error = detail;
          continue;
        }
        const score = j.data?.abuseConfidenceScore ?? null;
        const reports = j.data?.totalReports ?? null;
        this.upsertAbuse.run({ ip: c.ip, score, reports, at: now });
        fetched += 1;
      } catch (err) {
        error = err instanceof Error ? err.message : String(err);
      }
    }
    return { fetched, attempted, error };
  }
}
