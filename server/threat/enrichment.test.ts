import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { DatabaseSync } from "node:sqlite";

import { EnrichmentWorker } from "./enrichment.ts";
import { resetAbuseQuota, abuseQuotaExhausted, abuseQuota, abuseBlockQuota } from "./quota.ts";
import type { ThreatIntelSettings } from "../config.ts";

const NOW = Date.now();
const DAY = 24 * 60 * 60 * 1000;

function makeDb() {
  const db = new DatabaseSync(":memory:");
  db.exec(`
    CREATE TABLE firewall_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      time INTEGER NOT NULL,
      src_ip TEXT, dst_ip TEXT, src_port INTEGER, dst_port INTEGER,
      proto TEXT, rule TEXT, action TEXT, message_type TEXT, raw_json TEXT
    );
    CREATE TABLE ip_enrichment (
      ip TEXT PRIMARY KEY, country TEXT, cc TEXT, city TEXT, isp TEXT,
      geo_fetched_at INTEGER, abuse_score INTEGER, abuse_reports INTEGER, abuse_fetched_at INTEGER,
      asn TEXT, org TEXT, ptr TEXT, meta_fetched_at INTEGER
    );
    CREATE TABLE known_targets (
      id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, value TEXT, label TEXT, note TEXT, created_at INTEGER
    );
  `);
  return db;
}

function insertFw(
  db: DatabaseSync,
  ip: string,
  time = NOW - 60_000,
  dst = "83.253.187.68",
  action = "deny",
) {
  db.prepare(`INSERT INTO firewall_events (time, src_ip, dst_ip, src_port, dst_port, proto, rule, action, message_type)
    VALUES (?, ?, ?, 1234, 23, 'TCP', 'Block All Traffic', ?, NULL)`).run(time, ip, dst, action);
}

function cfg(over: Partial<ThreatIntelSettings> = {}): ThreatIntelSettings {
  return {
    abuseIpdbKey: "test-key",
    feeds: {},
    checkOnMiss: true,
    autoEnrich: true,
    autoEnrichMaxPerHour: 40,
    cacheTtlDays: 30,
    checkBlockPerDay: 100,
    ...over,
  };
}

type FetchCall = { url: string; body?: string };
type FakeOpts = {
  abuseStatus?: number;
  abuseScore?: number;
  retryAfter?: string;
  checkHeaders?: Record<string, string>;
  blockStatus?: number;
  blockHeaders?: Record<string, string>;
  blockReported?: Record<string, Array<{ ipAddress: string; abuseConfidenceScore: number; numReports: number }>>;
  blockErrors?: Array<{ detail?: string }>;
};

function fakeFetch(calls: FetchCall[], opts: FakeOpts = {}) {
  const fn = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    calls.push({ url, body: typeof init?.body === "string" ? init.body : undefined });

    if (url.startsWith("http://ip-api.com/batch")) {
      const arr = JSON.parse(String(init?.body ?? "[]")) as Array<{ query: string }>;
      return new Response(
        JSON.stringify(
          arr.map((q) => ({
            query: q.query,
            status: "success",
            country: "Russia",
            countryCode: "RU",
            city: "Moscow",
            isp: "Some ISP",
            org: "Example Org",
            as: "AS15169 Example Org",
          })),
        ),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }

    if (url.includes("/api/v2/check-block")) {
      const network = new URL(url).searchParams.get("network") ?? "";
      const status = opts.blockStatus ?? 200;
      if (status !== 200) {
        return new Response(
          JSON.stringify({ errors: opts.blockErrors ?? [{ detail: "error" }] }),
          { status, headers: { "content-type": "application/json", ...(opts.blockHeaders ?? {}) } },
        );
      }
      return new Response(
        JSON.stringify({ data: { reportedAddress: opts.blockReported?.[network] ?? [] } }),
        { status: 200, headers: { "content-type": "application/json", ...(opts.blockHeaders ?? {}) } },
      );
    }

    if (url.includes("/api/v2/check?")) {
      const status = opts.abuseStatus ?? 200;
      const headers: Record<string, string> = { ...(opts.checkHeaders ?? {}) };
      if (status === 429 && opts.retryAfter) headers["retry-after"] = opts.retryAfter;
      if (status !== 200) {
        return new Response(
          JSON.stringify({ errors: [{ detail: status === 429 ? "Daily rate limit exceeded" : "blocked" }] }),
          { status, headers },
        );
      }
      return new Response(
        JSON.stringify({ data: { abuseConfidenceScore: opts.abuseScore ?? 77, totalReports: 5 } }),
        { status: 200, headers: { "content-type": "application/json", ...headers } },
      );
    }

    throw new Error(`unexpected fetch ${url}`);
  }) as typeof fetch;
  return fn;
}

describe("EnrichmentWorker", () => {
  let db: DatabaseSync;
  const logs: string[] = [];

  beforeEach(() => {
    db = makeDb();
    logs.length = 0;
    resetAbuseQuota();
  });
  afterEach(() => {
    db.close();
    resetAbuseQuota();
  });

  function makeWorker(opts: {
    calls: FetchCall[];
    cfgOver?: Partial<ThreatIntelSettings>;
    feedIps?: string[];
    fake?: FakeOpts;
    configObj?: ThreatIntelSettings;
  }) {
    return new EnrichmentWorker({
      db: db as never,
      getConfig: () => opts.configObj ?? cfg(opts.cfgOver),
      threatFeeds: { lookup: (ip) => (opts.feedIps?.includes(ip) ? ["firehol_level1"] : null) },
      fetchFn: fakeFetch(opts.calls, {
        abuseStatus: opts.fake?.abuseStatus,
        abuseScore: opts.fake?.abuseScore,
        retryAfter: opts.fake?.retryAfter,
        checkHeaders: opts.fake?.checkHeaders,
        blockStatus: opts.fake?.blockStatus,
        blockHeaders: opts.fake?.blockHeaders,
        blockReported: opts.fake?.blockReported,
        blockErrors: opts.fake?.blockErrors,
      }),
      resolveAbuseKey: () => "test-key",
      reverseDns: async () => "",
      intervalMs: 60_000,
      initialDelayMs: 60_000,
      logger: { info: (m) => logs.push(m), warn: (m) => logs.push(m) },
    });
  }

  it("enriches external IPs with GeoIP and AbuseIPDB, skipping feeds and private IPs", async () => {
    insertFw(db, "203.0.113.10"); // feed match → geo only
    insertFw(db, "198.51.100.20"); // geo + abuse
    insertFw(db, "192.168.1.50", NOW - 60_000, "192.168.1.1"); // private → ignored

    const calls: FetchCall[] = [];
    const worker = makeWorker({ calls, feedIps: ["203.0.113.10"] });
    const res = await worker.tick();
    expect(res).toEqual({ geo: 2, abuse: 1 });

    const geoCall = calls.find((c) => c.url.includes("ip-api.com/batch"))!;
    const geoIps = (JSON.parse(geoCall.body!) as Array<{ query: string }>).map((q) => q.query).sort();
    expect(geoIps).toEqual(["198.51.100.20", "203.0.113.10"]);

    const abuseCalls = calls.filter((c) => c.url.includes("/api/v2/check?"));
    expect(abuseCalls).toHaveLength(1);
    expect(abuseCalls[0].url).toContain("198.51.100.20");

    const rows = db.prepare("SELECT ip, country, abuse_score, abuse_reports FROM ip_enrichment ORDER BY ip").all() as Array<{
      ip: string; country: string; abuse_score: number | null; abuse_reports: number | null;
    }>;
    expect(rows).toEqual([
      { ip: "198.51.100.20", country: "Russia", abuse_score: 77, abuse_reports: 5 },
      { ip: "203.0.113.10", country: "Russia", abuse_score: null, abuse_reports: null },
    ]);
    // Private IP never touched
    expect(db.prepare("SELECT * FROM ip_enrichment WHERE ip = '192.168.1.50'").get()).toBeUndefined();

    const st = worker.status();
    expect(st.totalGeo).toBe(2);
    expect(st.totalAbuse).toBe(1);
    expect(st.pendingGeo).toBe(0);
    expect(st.pendingAbuse).toBe(0);
    expect(st.lookupsLastHour).toBe(1);
  });

  it("does no work when fresh cache covers every IP", async () => {
    insertFw(db, "198.51.100.20");
    const calls: FetchCall[] = [];
    const worker = makeWorker({ calls });
    expect(await worker.tick()).toEqual({ geo: 1, abuse: 1 });
    expect(calls).toHaveLength(2);

    const calls2: FetchCall[] = [];
    const worker2 = makeWorker({ calls: calls2 });
    expect(await worker2.tick()).toEqual({ geo: 0, abuse: 0 });
    expect(calls2).toHaveLength(0);
  });

  it("respects the 30-day cache TTL for geo and abuse lookups", async () => {
    insertFw(db, "198.51.100.20");
    db.prepare(
      `INSERT INTO ip_enrichment (ip, country, cc, city, isp, geo_fetched_at, abuse_score, abuse_reports, abuse_fetched_at, meta_fetched_at)
       VALUES (?, 'Russia', 'RU', 'Moscow', 'ISP', ?, 50, 2, ?, ?)`,
    ).run("198.51.100.20", NOW - 10 * DAY, NOW - 10 * DAY, NOW - 10 * DAY);

    // 10 days old is still fresh under the 30-day default.
    const calls: FetchCall[] = [];
    const w30 = makeWorker({ calls });
    expect(await w30.tick()).toEqual({ geo: 0, abuse: 0 });
    expect(calls).toHaveLength(0);

    // With a 5-day TTL the same row is stale → refetched.
    const calls2: FetchCall[] = [];
    const w5 = makeWorker({ calls: calls2, cfgOver: { cacheTtlDays: 5 } });
    expect(await w5.tick()).toEqual({ geo: 1, abuse: 1 });
    const row = db.prepare("SELECT abuse_score FROM ip_enrichment WHERE ip = '198.51.100.20'").get() as { abuse_score: number };
    expect(row.abuse_score).toBe(77);
  });

  it("only spends AbuseIPDB on blocked sources, not allowed outbound destinations", async () => {
    // LAN client allowed to reach an external host: dst is external but never blocked.
    db.prepare(`INSERT INTO firewall_events (time, src_ip, dst_ip, src_port, dst_port, proto, rule, action, message_type)
      VALUES (?, '192.168.1.10', '93.184.216.34', 51000, 443, 'TCP', 'Allow Web', 'allow', NULL)`)
      .run(NOW - 60_000);

    const calls: FetchCall[] = [];
    const worker = makeWorker({ calls });
    const res = await worker.tick();
    expect(res).toEqual({ geo: 1, abuse: 0 });
    expect(calls.filter((c) => c.url.includes("abuseipdb"))).toHaveLength(0);
    const row = db.prepare("SELECT geo_fetched_at, abuse_fetched_at FROM ip_enrichment WHERE ip = '93.184.216.34'").get() as {
      geo_fetched_at: number | null; abuse_fetched_at: number | null;
    };
    expect(row.geo_fetched_at).toBeGreaterThan(0);
    expect(row.abuse_fetched_at).toBeNull();
  });

  it("prioritises blocked sources by hit count", async () => {
    insertFw(db, "198.51.100.10");
    for (let i = 0; i < 4; i++) insertFw(db, "203.0.113.20", NOW - 60_000 - i);

    const calls: FetchCall[] = [];
    const worker = makeWorker({ calls, cfgOver: { autoEnrichMaxPerHour: 1, checkBlockPerDay: 0 } });
    const res = await worker.tick();
    expect(res.geo).toBe(2);
    expect(res.abuse).toBe(1);
    const checkCalls = calls.filter((c) => c.url.includes("/api/v2/check?"));
    expect(checkCalls).toHaveLength(1);
    expect(checkCalls[0].url).toContain("203.0.113.20");
  });

  it("uses /check-block for /24s with 2+ queued IPs and falls back to /check for singletons", async () => {
    insertFw(db, "198.51.100.10");
    insertFw(db, "198.51.100.11");
    insertFw(db, "203.0.113.20");
    const futureReset = Math.floor((NOW + 6 * 3600_000) / 1000);

    const calls: FetchCall[] = [];
    const worker = makeWorker({
      calls,
      fake: {
        blockReported: {
          "198.51.100.0/24": [{ ipAddress: "198.51.100.10", abuseConfidenceScore: 91, numReports: 7 }],
        },
        blockHeaders: {
          "x-ratelimit-limit": "100",
          "x-ratelimit-remaining": "99",
          "x-ratelimit-reset": String(futureReset),
        },
      },
    });
    const res = await worker.tick();
    expect(res).toEqual({ geo: 3, abuse: 3 });

    const blockCalls = calls.filter((c) => c.url.includes("/api/v2/check-block"));
    expect(blockCalls).toHaveLength(1);
    expect(blockCalls[0].url).toContain(encodeURIComponent("198.51.100.0/24"));
    expect(blockCalls[0].url).toContain("maxAgeInDays=30");
    const checkCalls = calls.filter((c) => c.url.includes("/api/v2/check?"));
    expect(checkCalls).toHaveLength(1);
    expect(checkCalls[0].url).toContain("203.0.113.20");

    const rows = db.prepare("SELECT ip, abuse_score, abuse_reports FROM ip_enrichment WHERE abuse_fetched_at IS NOT NULL ORDER BY ip").all() as Array<{
      ip: string; abuse_score: number; abuse_reports: number;
    }>;
    expect(rows).toEqual([
      { ip: "198.51.100.10", abuse_score: 91, abuse_reports: 7 },
      { ip: "198.51.100.11", abuse_score: 0, abuse_reports: 0 }, // absent from block report → no reports
      { ip: "203.0.113.20", abuse_score: 77, abuse_reports: 5 },
    ]);
    const st = worker.status();
    expect(st.blockQuota.limit).toBe(100);
    expect(st.blockQuota.remaining).toBe(99);
    expect(st.totalAbuse).toBe(3);
  });

  it("disables /check-block permanently on 402/422 (unsupported plan)", async () => {
    insertFw(db, "198.51.100.10");
    insertFw(db, "198.51.100.11");
    const calls: FetchCall[] = [];
    const worker = makeWorker({ calls, fake: { blockStatus: 402, blockErrors: [{ detail: "plan limit" }] } });
    const res = await worker.tick();
    // Falls through to per-IP /check for both.
    expect(res.abuse).toBe(2);
    expect(worker.status().checkBlockUnsupported).toBe(true);

    const calls2: FetchCall[] = [];
    insertFw(db, "198.51.100.12");
    insertFw(db, "198.51.100.13");
    (worker as unknown as { fetchFn: typeof fetch }).fetchFn = fakeFetch(calls2);
    const res2 = await worker.tick();
    // Same worker remembers the 402 and resolves both via per-IP /check.
    expect(res2.abuse).toBe(2);
    expect(calls2.filter((c) => c.url.includes("check-block"))).toHaveLength(0);
    expect(calls2.filter((c) => c.url.includes("/api/v2/check?"))).toHaveLength(2);
  });

  it("respects the per-hour AbuseIPDB budget while still doing GeoIP", async () => {
    insertFw(db, "198.51.100.1");
    insertFw(db, "198.51.100.2");
    insertFw(db, "198.51.100.3");
    const calls: FetchCall[] = [];
    const worker = makeWorker({
      calls,
      cfgOver: { autoEnrichMaxPerHour: 2, checkBlockPerDay: 0 },
    });
    const res = await worker.tick();
    expect(res.geo).toBe(3);
    expect(res.abuse).toBe(2);
    expect(calls.filter((c) => c.url.includes("/api/v2/check?"))).toHaveLength(2);
    expect(worker.status().pendingAbuse).toBe(1);
    expect(worker.status().lookupsLastHour).toBe(2);

    // Second run in the same hour has zero budget left.
    const calls2: FetchCall[] = [];
    const worker2 = makeWorker({ calls: calls2, cfgOver: { autoEnrichMaxPerHour: 0, checkBlockPerDay: 0 } });
    expect(await worker2.tick()).toEqual({ geo: 0, abuse: 0 });
  });

  it("skips known/trusted IPs even when they hit the firewall", async () => {
    insertFw(db, "203.0.113.77");
    db.prepare("INSERT INTO known_targets (kind, value, label, note, created_at) VALUES ('ip', '203.0.113.77', 'work scanner', NULL, ?)")
      .run(NOW);
    const calls: FetchCall[] = [];
    const worker = makeWorker({ calls });
    expect(await worker.tick()).toEqual({ geo: 0, abuse: 0 });
    expect(calls).toHaveLength(0);
    expect(db.prepare("SELECT * FROM ip_enrichment WHERE ip = '203.0.113.77'").get()).toBeUndefined();
  });

  it("stores ASN/org and reverse DNS from GeoIP enrichment", async () => {
    insertFw(db, "198.51.100.20");
    const calls: FetchCall[] = [];
    const worker = new EnrichmentWorker({
      db: db as never,
      getConfig: () => cfg(),
      threatFeeds: { lookup: () => null },
      fetchFn: fakeFetch(calls),
      resolveAbuseKey: () => "test-key",
      reverseDns: async (ip) => (ip === "198.51.100.20" ? "host.example.test" : ""),
      intervalMs: 60_000,
      initialDelayMs: 60_000,
      logger: { info: () => {}, warn: () => {} },
    });
    await worker.tick();
    const row = db.prepare("SELECT asn, org, ptr, meta_fetched_at FROM ip_enrichment WHERE ip = '198.51.100.20'").get() as {
      asn: string | null; org: string | null; ptr: string | null; meta_fetched_at: number | null;
    };
    expect(row.asn).toBe("AS15169 Example Org");
    expect(row.org).toBe("Example Org");
    expect(row.ptr).toBe("host.example.test");
    expect(row.meta_fetched_at).toBeGreaterThan(0);
  });

  it("does nothing when autoEnrich is disabled", async () => {
    insertFw(db, "198.51.100.20");
    const calls: FetchCall[] = [];
    const worker = makeWorker({ calls, cfgOver: { autoEnrich: false } });
    expect(await worker.tick()).toEqual({ geo: 0, abuse: 0 });
    expect(calls).toHaveLength(0);
    expect(worker.status().enabled).toBe(false);
  });

  it("backs off on AbuseIPDB 429, honours Retry-After and records the quota error", async () => {
    insertFw(db, "198.51.100.1");
    insertFw(db, "198.51.100.2");
    const calls: FetchCall[] = [];
    const before = Date.now();
    const worker = makeWorker({
      calls,
      fake: { abuseStatus: 429, retryAfter: "120" },
      cfgOver: { checkBlockPerDay: 0 },
    });
    const res = await worker.tick();
    expect(res.geo).toBe(2);
    expect(res.abuse).toBe(0);
    expect(abuseQuotaExhausted()).toBe(true);
    expect(worker.status().quotaExhausted).toBe(true);
    expect(calls.filter((c) => c.url.includes("/api/v2/check?"))).toHaveLength(1);
    const retryAt = abuseQuota.retryAt!;
    expect(retryAt).toBeGreaterThanOrEqual(before + 110_000);
    expect(retryAt).toBeLessThanOrEqual(Date.now() + 130_000);

    // While quota is exhausted, a new IP gets geo but no AbuseIPDB request.
    insertFw(db, "198.51.100.3");
    const calls2: FetchCall[] = [];
    const worker2 = makeWorker({ calls: calls2, fake: { abuseStatus: 429 }, cfgOver: { checkBlockPerDay: 0 } });
    const res2 = await worker2.tick();
    expect(res2.geo).toBe(1);
    expect(res2.abuse).toBe(0);
    expect(calls2.filter((c) => c.url.includes("/api/v2/check?"))).toHaveLength(0);
  });

  it("stops before an explicit 429 when X-RateLimit-Remaining hits 0", async () => {
    insertFw(db, "198.51.100.1");
    insertFw(db, "203.0.113.2");
    const futureReset = Math.floor((NOW + 5 * 3600_000) / 1000);
    const calls: FetchCall[] = [];
    const worker = makeWorker({
      calls,
      cfgOver: { checkBlockPerDay: 0, autoEnrichMaxPerHour: 10 },
      fake: {
        checkHeaders: {
          "x-ratelimit-limit": "1000",
          "x-ratelimit-remaining": "0",
          "x-ratelimit-reset": String(futureReset),
        },
      },
    });
    const res = await worker.tick();
    expect(res.abuse).toBe(1);
    expect(calls.filter((c) => c.url.includes("/api/v2/check?"))).toHaveLength(1);
    const st = worker.status();
    expect(st.checkQuota.limit).toBe(1000);
    expect(st.checkQuota.remaining).toBe(0);
    expect(st.quotaExhausted).toBe(true);
    expect(abuseBlockQuota.remaining).toBeNull();

    // A follow-up tick with a freshly seen IP does GeoIP but no /check.
    insertFw(db, "203.0.113.9");
    const calls2: FetchCall[] = [];
    (worker as unknown as { fetchFn: typeof fetch }).fetchFn = fakeFetch(calls2);
    const res2 = await worker.tick();
    expect(res2.geo).toBe(1);
    expect(res2.abuse).toBe(0);
    expect(calls2.filter((c) => c.url.includes("/api/v2/check?"))).toHaveLength(0);
  });
});
