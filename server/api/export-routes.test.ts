import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Fastify, { type FastifyInstance } from "fastify";
import cookie from "@fastify/cookie";

// The exporter and routes only need better-sqlite3's prepare/get/all/run
// surface; node:sqlite provides it without a native build step.
vi.mock("better-sqlite3", async () => {
  const m = await import("node:sqlite");
  return { default: m.DatabaseSync };
});

vi.mock("../threat/feeds.ts", () => ({
  ThreatFeedManager: class {},
}));

import { DatabaseSync } from "node:sqlite";
import { ConfigStore } from "../config.ts";
import { FirewallLogExporter } from "../export/firewall-log.ts";
import { registerApi } from "./routes.ts";

type Fixture = {
  app: FastifyInstance;
  db: DatabaseSync;
  dir: string;
  config: ConfigStore;
  exporter: FirewallLogExporter;
};

async function buildFixture(feedIps: string[] = []): Promise<Fixture> {
  const dir = mkdtempSync(join(tmpdir(), "firesight-api-"));
  const db = new DatabaseSync(":memory:");
  db.exec(`
    CREATE TABLE firewall_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      syslog_id INTEGER NOT NULL DEFAULT 0,
      time INTEGER NOT NULL,
      rule TEXT, action TEXT, event_type TEXT, message_type TEXT,
      client_mac TEXT, src_ip TEXT, src_port INTEGER, dst_ip TEXT, dst_port INTEGER,
      proto TEXT, vap TEXT, rssi INTEGER, reason TEXT, raw_json TEXT
    );
    CREATE TABLE ip_enrichment (
      ip TEXT PRIMARY KEY, country TEXT, cc TEXT, city TEXT, isp TEXT,
      asn TEXT, org TEXT, ptr TEXT, meta_fetched_at INTEGER,
      geo_fetched_at INTEGER, abuse_score INTEGER, abuse_reports INTEGER, abuse_fetched_at INTEGER
    );
    CREATE TABLE known_targets (
      id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, value TEXT, label TEXT, note TEXT, created_at INTEGER
    );
    CREATE TABLE saved_hunts (
      id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, query_json TEXT, created_at INTEGER
    );
    CREATE TABLE client_name_cache (mac TEXT PRIMARY KEY, name TEXT);
    CREATE TABLE internal_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT, syslog_id INTEGER NOT NULL DEFAULT 0,
      time INTEGER NOT NULL, host TEXT, source TEXT NOT NULL, event_type TEXT NOT NULL,
      outcome TEXT, client_mac TEXT, client_ip TEXT, client_name TEXT,
      vap TEXT, rssi INTEGER, reason TEXT, raw_json TEXT
    );
    CREATE TABLE wifi_auth_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT, time INTEGER NOT NULL, mac TEXT NOT NULL,
      vap TEXT, event_type TEXT, message_type TEXT, assoc_status INTEGER,
      auth_failures INTEGER, rssi INTEGER, reason_code TEXT, reason TEXT
    );
    CREATE TABLE dhcp_leases (
      id INTEGER PRIMARY KEY AUTOINCREMENT, time INTEGER NOT NULL, mac TEXT NOT NULL,
      ip TEXT NOT NULL, hostname TEXT, op TEXT
    );
  `);

  const config = new ConfigStore(join(dir, "config.json"));
  const exporter = new FirewallLogExporter({
    db: db as unknown as import("better-sqlite3").Database,
    getConfig: () => ({ ...config.get().logExport, dir: join(dir, "logs") }),
    threatFeeds: { lookup: (ip) => (feedIps.includes(ip) ? ["firehol_level1"] : null) },
    tickMs: 60_000,
    logger: { info: () => {}, warn: () => {} },
  });

  const app = Fastify();
  await app.register(cookie);
  await registerApi(app, {
    db: db as unknown as import("better-sqlite3").Database,
    auth: {} as never,
    config,
    unifi: { getStatus: () => ({ enabled: false, configured: false, lastOk: false }) } as never,
    retention: { state: { last: null }, run: () => {} },
    threatFeeds: {
      lookup: (ip: string) => (feedIps.includes(ip) ? ["firehol_level1"] : null),
      status: () => [],
      refreshDue: async () => ({}),
      refreshOne: async () => ({}),
    } as never,
    exporter,
    enrichment: {
      status: () => ({
        enabled: true, running: false, abuseEnabled: true, quotaExhausted: false,
        pendingGeo: 0, pendingAbuse: 0, lookupsLastHour: 0, maxPerHour: 40,
        lastRunAt: null, lastError: null, totalGeo: 0, totalAbuse: 0,
      }),
      tick: async () => ({ geo: 0, abuse: 0 }),
    } as never,
    disableAuth: true,
  });
  await app.ready();
  return { app, db, dir, config, exporter };
}

describe("export settings + status API", () => {
  let fx: Fixture;

  beforeEach(async () => {
    fx = await buildFixture();
  });
  afterEach(async () => {
    await fx.app.close();
    fx.db.close();
    rmSync(fx.dir, { recursive: true, force: true });
  });

  it("exposes default logExport settings", async () => {
    const res = await fx.app.inject({ method: "GET", url: "/api/settings" });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body.logExport).toMatchObject({
      enabled: false,
      dir: "/data/logs",
      fileName: "firewall-events.jsonl",
      actions: [],
      directions: [],
      minThreatScore: 0,
      maxFileMb: 10,
      maxFiles: 5,
      retentionDays: 30,
    });
  });

  it("validates and persists logExport settings", async () => {
    const res = await fx.app.inject({
      method: "PUT",
      url: "/api/settings",
      payload: {
        logExport: {
          enabled: true,
          dir: "/etc/should-be-rejected",
          fileName: "../../escape.jsonl",
          actions: ["DENY", "bogus-action"],
          directions: ["inbound", "sideways"],
          minThreatScore: 250,
          maxFileMb: 0,
          maxFiles: 999,
          retentionDays: -5,
        },
      },
    });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body.logExport).toMatchObject({
      enabled: true,
      dir: "/data/logs",
      fileName: "escape.jsonl",
      actions: ["deny"],
      directions: ["inbound"],
      minThreatScore: 100,
      maxFileMb: 1,
      maxFiles: 100,
      retentionDays: 0,
    });
    // Persisted to disk
    const reloaded = new ConfigStore(join(fx.dir, "config.json"));
    expect(reloaded.get().logExport.enabled).toBe(true);
    expect(reloaded.get().logExport.actions).toEqual(["deny"]);
  });

  it("accepts a nested directory under /data", async () => {
    const res = await fx.app.inject({
      method: "PUT",
      url: "/api/settings",
      payload: { logExport: { dir: "/data/logs/firesight", enabled: true } },
    });
    expect(res.statusCode).toBe(200);
    expect(res.json().logExport.dir).toBe("/data/logs/firesight");
  });

  it("rejects a PUT with no recognised sections", async () => {
    const res = await fx.app.inject({ method: "PUT", url: "/api/settings", payload: {} });
    expect(res.statusCode).toBe(400);
  });

  it("reports export status including written events", async () => {
    fx.config.update({ logExport: { ...fx.config.get().logExport, enabled: true } });
    fx.exporter.tick(); // set cursor at end of empty table
    fx.db.prepare(
      `INSERT INTO firewall_events (time, rule, action, src_ip, src_port, dst_ip, dst_port, proto, raw_json)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      Date.parse("2027-01-02T10:00:00Z"), "Block All Traffic", "deny",
      "162.219.178.250", 24314, "83.253.187.68", 23, "TCP",
      JSON.stringify({ descr: "[WAN_LOCAL]Block All Traffic", in: "eth3" }),
    );
    expect(fx.exporter.tick()).toBe(1);

    const res = await fx.app.inject({ method: "GET", url: "/api/export/status" });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body.ok).toBe(true);
    expect(body.written).toBe(1);
    expect(body.files).toHaveLength(1);
    expect(body.files[0].size).toBeGreaterThan(0);
    expect(body.config).toMatchObject({ enabled: true });
  });
});

describe("/api/internal/events", () => {
  let fx: Fixture;

  beforeEach(async () => {
    fx = await buildFixture();
    const T = Date.parse("2027-01-02T10:00:00Z");
    fx.db.prepare(`INSERT INTO internal_events
      (time, host, source, event_type, outcome, client_mac, client_ip, client_name, vap, rssi, reason, raw_json)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(
      T, "Berget-UDR7", "cef", "wifi_client_roamed", "success",
      "f0:d7:93:13:59:17", "172.16.10.124", "Ella iPhone", "Berget", -72, "roamed",
      JSON.stringify({ UNIFIconnectedToDeviceName: "U7 Pro XG" }),
    );
    fx.db.prepare(`INSERT INTO wifi_auth_events
      (time, mac, vap, event_type, message_type, assoc_status, auth_failures, rssi, reason_code, reason)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(
      T + 1000, "f0:d7:93:13:59:17", "wifi0ap0", "failure", "STA_ASSOC_TRACKER", 0, 2, null, "15", "4-way handshake timeout",
    );
    fx.db.prepare("INSERT INTO dhcp_leases (time, mac, ip, hostname, op) VALUES (?, ?, ?, ?, ?)")
      .run(T + 2000, "f0:d7:93:13:59:17", "172.16.10.124", "Ella iPhone", "DHCPACK");
  });
  afterEach(async () => {
    await fx.app.close();
    fx.db.close();
    rmSync(fx.dir, { recursive: true, force: true });
  });

  it("returns merged internal events newest first", async () => {
    const res = await fx.app.inject({ method: "GET", url: "/api/internal/events?limit=50" });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body).toHaveLength(3);
    expect(body.map((r: { event_type: string }) => r.event_type)).toEqual(["dhcp_ack", "failure", "wifi_client_roamed"]);
    expect(body[0].category).toBe("other");
    expect(body[1].category).toBe("auth-failure");
    expect(body[2].category).toBe("roam");
  });

  it("supports category and q filters", async () => {
    const cat = await fx.app.inject({ method: "GET", url: "/api/internal/events?category=auth-failure" });
    expect(cat.json().map((r: { event_type: string }) => r.event_type)).toEqual(["failure"]);

    const q = await fx.app.inject({ method: "GET", url: "/api/internal/events?q=ella" });
    expect(q.json()).toHaveLength(2);
  });

  it("buckets merged internal events", async () => {
    const T = Date.parse("2027-01-02T10:00:00Z");
    const res = await fx.app.inject({
      method: "GET",
      url: `/api/internal/buckets?since=${T - 60_000}&until=${T + 600_000}&bucketMs=600000`,
    });
    expect(res.statusCode).toBe(200);
    const rows = res.json();
    expect(Array.isArray(rows)).toBe(true);
    const totals = rows.reduce(
      (a: Record<string, number>, r: Record<string, number>) => ({
        roam: a.roam + r.roam,
        authFailure: a.authFailure + r.authFailure,
        other: a.other + r.other,
      }),
      { roam: 0, authFailure: 0, other: 0 },
    );
    expect(totals).toEqual({ roam: 1, authFailure: 1, other: 1 });
  });
});

describe("/api/ipinfo feed handling", () => {
  let fx: Fixture;

  beforeEach(async () => {
    fx = await buildFixture(["92.118.39.6"]);
  });
  afterEach(async () => {
    await fx.app.close();
    fx.db.close();
    rmSync(fx.dir, { recursive: true, force: true });
  });

  it("reports a blocklist hit separately and does not fabricate a 100% AbuseIPDB score", async () => {
    const now = Date.now();
    fx.db.prepare(
      `INSERT INTO ip_enrichment (ip, country, cc, city, isp, geo_fetched_at, abuse_score, abuse_reports, abuse_fetched_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run("92.118.39.6", "Russia", "RU", "Moscow", "Some ISP", now, null, null, now);

    const res = await fx.app.inject({ method: "GET", url: "/api/ipinfo?ips=92.118.39.6" });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body.data["92.118.39.6"].threatFeeds).toEqual(["firehol_level1"]);
    expect(body.data["92.118.39.6"].abuseScore).toBeUndefined();

    const row = fx.db.prepare("SELECT abuse_score FROM ip_enrichment WHERE ip = ?").get("92.118.39.6") as
      | { abuse_score: number | null }
      | undefined;
    expect(row?.abuse_score ?? null).toBeNull();
  });

  it("never calls AbuseIPDB from the page when background enrichment is on", async () => {
    fx.config.update({
      threatIntel: {
        ...fx.config.get().threatIntel,
        abuseIpdbKey: "test-key",
        autoEnrich: true,
        checkOnMiss: true,
        cacheTtlDays: 30,
      },
    });
    const now = Date.now();
    fx.db.prepare(
      `INSERT OR REPLACE INTO ip_enrichment
       (ip, country, cc, city, isp, geo_fetched_at, abuse_score, abuse_reports, abuse_fetched_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run("198.51.100.44", "Testland", "TL", "Testville", "ISP", now, null, null, null);

    const fetchSpy = vi.fn(async () => { throw new Error("outbound fetch must not happen"); });
    vi.stubGlobal("fetch", fetchSpy);
    try {
      const res = await fx.app.inject({ method: "GET", url: "/api/ipinfo?ips=198.51.100.44" });
      expect(res.statusCode).toBe(200);
      const body = res.json();
      expect(body.backgroundEnrichment).toBe(true);
      expect(body.abuseFetched).toBe(0);
      expect(fetchSpy).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
