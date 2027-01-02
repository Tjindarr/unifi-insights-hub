// Background enrichment worker.
//
// External IPs that show up in firewall_events get their GeoIP (ip-api.com)
// and — when not already covered by a local blocklist feed — an AbuseIPDB
// confidence score without anyone needing to open the Firewall page. That
// keeps the JSONL export and the UI populated.
//
// Guard rails:
//   - GeoIP: ip-api.com/batch, max 2 batches (200 IPs) per run, cached 7 days
//   - AbuseIPDB /check: local hourly budget (`autoEnrichMaxPerHour`, default
//     40 ≈ 960/day, below the free-tier 1000/day), cached 7 days, and shares
//     the process-wide 429/403 backoff from quota.ts with /api/ipinfo
//   - IPs matched by a local feed skip AbuseIPDB entirely
//   - Disabled with threatIntel.autoEnrich = false

import type Database from "better-sqlite3";

import type { ThreatIntelSettings } from "../config.ts";
import { isPrivateIp } from "../export/firewall-log.ts";
import { abuseQuota, abuseQuotaExhausted, markAbuseExhausted } from "./quota.ts";

const GEO_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const ABUSE_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const LOOKBACK_MS = 30 * 24 * 60 * 60 * 1000;
const GEO_BATCH = 100;
const MAX_GEO_PER_RUN = 200;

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
};

type WorkerOpts = {
  db: Database.Database;
  getConfig: () => ThreatIntelSettings;
  threatFeeds: { lookup: (ip: string) => string[] | null };
  intervalMs?: number;
  initialDelayMs?: number;
  fetchFn?: typeof fetch;
  resolveAbuseKey?: () => string;
  logger?: { info: (msg: string) => void; warn: (msg: string) => void };
};

type Candidate = { ip: string; hits: number; lastSeen: number };
type EnrichRow = { geo_fetched_at: number | null; abuse_fetched_at: number | null } | undefined;

export class EnrichmentWorker {
  private db: Database.Database;
  private getConfig: () => ThreatIntelSettings;
  private threatFeeds: { lookup: (ip: string) => string[] | null };
  private intervalMs: number;
  private initialDelayMs: number;
  private fetchFn: typeof fetch;
  private resolveAbuseKey: () => string;
  private logger: { info: (msg: string) => void; warn: (msg: string) => void };

  private timer: NodeJS.Timeout | null = null;
  private initialTimer: NodeJS.Timeout | null = null;
  private ticking = false;
  /** Timestamps (ms) of AbuseIPDB /check requests in the last hour. */
  private abuseTimes: number[] = [];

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
    this.resolveAbuseKey = opts.resolveAbuseKey ?? (() => {
      const ti = this.getConfig();
      return ti.abuseIpdbKey || process.env.ABUSEIPDB_KEY || process.env.ABUSEIPDB_API_KEY || "";
    });
    this.logger = opts.logger ?? { info: () => {}, warn: (m) => console.warn(m) };

    this.selEnrich = this.db.prepare(
      "SELECT geo_fetched_at, abuse_fetched_at FROM ip_enrichment WHERE ip = ?",
    );
    this.upsertGeo = this.db.prepare(`
      INSERT INTO ip_enrichment (ip, country, cc, city, isp, geo_fetched_at)
      VALUES (@ip, @country, @cc, @city, @isp, @at)
      ON CONFLICT(ip) DO UPDATE SET
        country = excluded.country, cc = excluded.cc, city = excluded.city,
        isp = excluded.isp, geo_fetched_at = excluded.geo_fetched_at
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
    };
  }

  /** One pass over the enrichment queue. Returns how many lookups ran. */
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
      const candidates = this.candidates(now);
      const geoQueue: string[] = [];
      const abuseQueue: string[] = [];
      const abuseKey = this.resolveAbuseKey();

      for (const { ip } of candidates) {
        const row = this.selEnrich.get(ip) as EnrichRow;
        const geoAt = row?.geo_fetched_at ?? 0;
        const abAt = row?.abuse_fetched_at ?? 0;
        if (now - geoAt > GEO_TTL_MS) geoQueue.push(ip);
        if (abuseKey && now - abAt > ABUSE_TTL_MS) {
          // Feed hits never need an AbuseIPDB lookup; the export/UI report the
          // feed sources directly.
          if (!this.threatFeeds.lookup(ip)?.length) abuseQueue.push(ip);
        }
      }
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
        SELECT ip, COUNT(*) AS hits, MAX(last) AS lastSeen FROM (
          -- External sources hitting the router / LAN.
          SELECT src_ip AS ip, time AS last FROM firewall_events
           WHERE src_ip IS NOT NULL AND time >= @since
          UNION ALL
          -- Destinations of outbound LAN traffic (src is private), e.g. ALLOW
          -- logs for a client talking to an external host. This avoids treating
          -- our own WAN address (dst of WAN_LOCAL denies) as a threat source.
          SELECT dst_ip AS ip, time AS last FROM firewall_events
           WHERE dst_ip IS NOT NULL AND time >= @since
             AND src_ip IS NOT NULL AND (
               src_ip GLOB '10.*' OR src_ip GLOB '192.168.*'
               OR src_ip GLOB '172.1[6-9].*' OR src_ip GLOB '172.2[0-9].*'
               OR src_ip GLOB '172.3[01].*' OR src_ip GLOB '127.*'
             )
        )
        WHERE ip NOT GLOB '*:*'
        GROUP BY ip
        ORDER BY lastSeen DESC
        LIMIT 1000
      `)
      .all({ since }) as Candidate[];
    return rows.filter((r) => r.ip && !isPrivateIp(r.ip));
  }

  private recentAbuseCount(now = Date.now()): number {
    const cutoff = now - 60 * 60_000;
    this.abuseTimes = this.abuseTimes.filter((t) => t >= cutoff);
    return this.abuseTimes.length;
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
          "http://ip-api.com/batch?fields=status,country,countryCode,city,isp,query",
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
        for (const it of arr) {
          const q = it?.query as string | undefined;
          if (!q) continue;
          this.upsertGeo.run({
            ip: q,
            country: (it.country as string | undefined) ?? null,
            cc: (it.countryCode as string | undefined) ?? null,
            city: (it.city as string | undefined) ?? null,
            isp: (it.isp as string | undefined) ?? null,
            at: now,
          });
          fetched += 1;
        }
      } catch (err) {
        error = err instanceof Error ? err.message : String(err);
        break;
      }
    }
    return { fetched, attempted, error };
  }

  private async enrichAbuse(
    queue: string[],
    abuseKey: string,
    ti: ThreatIntelSettings,
    now: number,
  ): Promise<{ fetched: number; attempted: number; error: string | null }> {
    if (!queue.length || !abuseKey) return { fetched: 0, attempted: 0, error: null };
    if (abuseQuotaExhausted()) return { fetched: 0, attempted: 0, error: abuseQuota.lastError };
    const maxPerHour = Math.max(0, Math.floor(Number(ti.autoEnrichMaxPerHour) || 0));
    const budget = Math.max(0, maxPerHour - this.recentAbuseCount(now));
    if (budget <= 0) return { fetched: 0, attempted: 0, error: null };

    let fetched = 0;
    let attempted = 0;
    let error: string | null = null;
    for (const ip of queue) {
      if (attempted >= budget) break;
      if (abuseQuotaExhausted()) {
        error = abuseQuota.lastError;
        break;
      }
      attempted += 1;
      this.abuseTimes.push(now);
      try {
        const r = await this.fetchFn(
          `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`,
          { headers: { Key: abuseKey, Accept: "application/json" } },
        );
        if (r.status === 429) {
          markAbuseExhausted("AbuseIPDB daily quota exhausted (HTTP 429)");
          error = abuseQuota.lastError;
          break;
        }
        if (!r.ok) {
          if (r.status === 403) {
            markAbuseExhausted(`AbuseIPDB request blocked (HTTP ${r.status})`);
            error = abuseQuota.lastError;
          } else {
            error = `AbuseIPDB HTTP ${r.status}`;
          }
          continue;
        }
        const j = (await r.json()) as {
          data?: { abuseConfidenceScore?: number; totalReports?: number };
          errors?: Array<{ detail?: string }>;
        };
        if (j.errors && j.errors.length) {
          const detail = j.errors[0]?.detail ?? "AbuseIPDB error";
          if (/quota|limit|exceed/i.test(detail)) {
            markAbuseExhausted(detail);
            error = detail;
            break;
          }
          error = detail;
          continue;
        }
        const score = j.data?.abuseConfidenceScore ?? null;
        const reports = j.data?.totalReports ?? null;
        this.upsertAbuse.run({ ip, score, reports, at: now });
        fetched += 1;
      } catch (err) {
        error = err instanceof Error ? err.message : String(err);
      }
    }
    return { fetched, attempted, error };
  }
}
