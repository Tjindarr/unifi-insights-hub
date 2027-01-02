import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { DatabaseSync } from "node:sqlite";

import { EnrichmentWorker } from "./enrichment.ts";
import { resetAbuseQuota, abuseQuotaExhausted } from "./quota.ts";
import type { ThreatIntelSettings } from "../config.ts";

const NOW = Date.now();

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
      geo_fetched_at INTEGER, abuse_score INTEGER, abuse_reports INTEGER, abuse_fetched_at INTEGER
    );
  `);
  return db;
}

function insertFw(db: DatabaseSync, ip: string, time = NOW - 60_000, dst = "83.253.187.68") {
  db.prepare(`INSERT INTO firewall_events (time, src_ip, dst_ip, src_port, dst_port, proto, rule, action, message_type)
    VALUES (?, ?, ?, 1234, 23, 'TCP', 'Block All Traffic', 'deny', NULL)`).run(time, ip, dst);
}

function cfg(over: Partial<ThreatIntelSettings> = {}): ThreatIntelSettings {
  return {
    abuseIpdbKey: "test-key",
    feeds: {},
    checkOnMiss: true,
    autoEnrich: true,
    autoEnrichMaxPerHour: 40,
    ...over,
  };
}

type FetchCall = { url: string; body?: string };
function fakeFetch(calls: FetchCall[], opts: { abuseStatus?: number; abuseScore?: number } = {}) {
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
          })),
        ),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (url.startsWith("https://api.abuseipdb.com")) {
      const status = opts.abuseStatus ?? 200;
      if (status !== 200) {
        return new Response(
          JSON.stringify({ errors: [{ detail: status === 429 ? "Daily rate limit exceeded" : "blocked" }] }),
          { status },
        );
      }
      return new Response(
        JSON.stringify({ data: { abuseConfidenceScore: opts.abuseScore ?? 77, totalReports: 5 } }),
        { status: 200, headers: { "content-type": "application/json" } },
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
    abuseStatus?: number;
  }) {
    return new EnrichmentWorker({
      db: db as never,
      getConfig: () => cfg(opts.cfgOver),
      threatFeeds: { lookup: (ip) => (opts.feedIps?.includes(ip) ? ["firehol_level1"] : null) },
      fetchFn: fakeFetch(opts.calls, { abuseStatus: opts.abuseStatus }),
      resolveAbuseKey: () => "test-key",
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

    const abuseCalls = calls.filter((c) => c.url.includes("api.abuseipdb.com"));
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

  it("respects the per-hour AbuseIPDB budget while still doing GeoIP", async () => {
    insertFw(db, "198.51.100.1");
    insertFw(db, "198.51.100.2");
    insertFw(db, "198.51.100.3");
    const calls: FetchCall[] = [];
    const worker = makeWorker({ calls, cfgOver: { autoEnrichMaxPerHour: 2 } });
    const res = await worker.tick();
    expect(res.geo).toBe(3);
    expect(res.abuse).toBe(2);
    expect(calls.filter((c) => c.url.includes("abuseipdb"))).toHaveLength(2);
    expect(worker.status().pendingAbuse).toBe(1);
    expect(worker.status().lookupsLastHour).toBe(2);

    // Second run in the same hour has zero budget left.
    const calls2: FetchCall[] = [];
    const worker2 = makeWorker({ calls: calls2, cfgOver: { autoEnrichMaxPerHour: 0 } });
    expect(await worker2.tick()).toEqual({ geo: 0, abuse: 0 });
  });

  it("does nothing when autoEnrich is disabled", async () => {
    insertFw(db, "198.51.100.20");
    const calls: FetchCall[] = [];
    const worker = makeWorker({ calls, cfgOver: { autoEnrich: false } });
    expect(await worker.tick()).toEqual({ geo: 0, abuse: 0 });
    expect(calls).toHaveLength(0);
    expect(worker.status().enabled).toBe(false);
  });

  it("backs off on AbuseIPDB 429 and records the quota error", async () => {
    insertFw(db, "198.51.100.1");
    insertFw(db, "198.51.100.2");
    const calls: FetchCall[] = [];
    const worker = makeWorker({ calls, abuseStatus: 429 });
    const res = await worker.tick();
    expect(res.geo).toBe(2);
    expect(res.abuse).toBe(0);
    expect(abuseQuotaExhausted()).toBe(true);
    expect(worker.status().quotaExhausted).toBe(true);
    expect(calls.filter((c) => c.url.includes("abuseipdb"))).toHaveLength(1);

    // While quota is exhausted, a new IP gets geo but no AbuseIPDB request.
    insertFw(db, "198.51.100.3");
    const calls2: FetchCall[] = [];
    const worker2 = makeWorker({ calls: calls2, abuseStatus: 429 });
    const res2 = await worker2.tick();
    expect(res2.geo).toBe(1);
    expect(res2.abuse).toBe(0);
    expect(calls2.filter((c) => c.url.includes("abuseipdb"))).toHaveLength(0);
  });
});
