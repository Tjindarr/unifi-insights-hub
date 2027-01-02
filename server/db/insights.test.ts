import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { DatabaseSync } from "node:sqlite";

import {
  configChanges,
  ipDetail,
  mapCountries,
  newDevices,
  riskyAllowed,
} from "./insights.ts";

describe("insights queries", () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let db: any;
  const now = Date.now();
  const M = 60_000;

  beforeEach(() => {
    db = new DatabaseSync(":memory:");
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
        asn TEXT, org TEXT, ptr TEXT, geo_fetched_at INTEGER,
        abuse_score INTEGER, abuse_reports INTEGER, abuse_fetched_at INTEGER
      );
      CREATE TABLE known_targets (
        id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, value TEXT, label TEXT, note TEXT, created_at INTEGER
      );
      CREATE TABLE dhcp_leases (time INTEGER, mac TEXT, ip TEXT, hostname TEXT, op TEXT);
      CREATE TABLE internal_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, time INTEGER, source TEXT, event_type TEXT,
        outcome TEXT, client_mac TEXT, client_ip TEXT, client_name TEXT, reason TEXT
      );
      CREATE TABLE wifi_auth_events (time INTEGER, mac TEXT, event_type TEXT);
      CREATE TABLE client_ip_history (mac TEXT, ip TEXT, time INTEGER);
      CREATE TABLE client_name_cache (mac TEXT PRIMARY KEY, name TEXT, priority INTEGER);
    `);

    db.prepare(`INSERT INTO ip_enrichment (ip, country, cc, city, isp, asn, org, ptr, geo_fetched_at, abuse_score, abuse_reports, abuse_fetched_at)
      VALUES ('198.51.100.9', 'Testland', 'TL', 'Testville', 'ISP', 'AS64500 Test Org', 'Test Org', 'host.test', ?, 87, 4, ?)`)
      .run(now, now);
    db.prepare(`INSERT INTO ip_enrichment (ip, country, cc, city, isp, asn, org, ptr, geo_fetched_at, abuse_score, abuse_reports, abuse_fetched_at)
      VALUES ('203.0.113.5', 'Friendly', 'FR', 'Ourtown', 'Other ISP', 'AS64501 Friendly', 'Friendly Corp', '', ?, 0, 0, ?)`)
      .run(now, now);
    db.prepare(`INSERT INTO ip_enrichment (ip, country, cc, city, isp, asn, org, ptr, geo_fetched_at, abuse_score, abuse_reports, abuse_fetched_at)
      VALUES ('93.184.216.34', 'United States', 'US', 'NY', 'ISP', 'AS1 Example', 'Example', '', ?, 0, 0, ?)`)
      .run(now, now);

    const ins = db.prepare(`INSERT INTO firewall_events
      (time, rule, action, event_type, message_type, client_mac, src_ip, src_port, dst_ip, dst_port, proto, reason)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);

    // blocked external character with 2 ports
    ins.run(now - 2 * M, "Block All Traffic", "deny", null, null, null, "198.51.100.9", 4444, "83.253.187.68", 23, "TCP", null);
    ins.run(now - 1 * M, "Block All Traffic", "deny", null, null, null, "198.51.100.9", 4445, "83.253.187.68", 22, "TCP", null);
    // allowed LAN -> risky external
    ins.run(now - 3 * M, "Allow Web", "allow", "wifi_client_allowed", "UNIFI_CEF_FIREWALL", "aa:bb:cc:dd:ee:ff", "192.168.1.10", 51000, "198.51.100.9", 443, "TCP", null);
    // allowed LAN -> benign external
    ins.run(now - 4 * M, "Allow Web", "allow", "wifi_client_allowed", "UNIFI_CEF_FIREWALL", "aa:bb:cc:dd:ee:ff", "192.168.1.10", 51001, "93.184.216.34", 443, "TCP", null);
    // known external source
    ins.run(now - 5 * M, "Block All Traffic", "deny", null, null, null, "203.0.113.5", 3333, "83.253.187.68", 23, "TCP", null);
    db.prepare(`INSERT INTO known_targets (kind, value, label, created_at) VALUES ('ip', '203.0.113.5', 'friendly', ?)`).run(now);

    // new devices in last 24h (dhcp + internal)
    db.prepare("INSERT INTO dhcp_leases VALUES (?, ?, ?, ?, ?)").run(now - 10 * M, "d0:11:22:33:44:55", "192.168.1.50", "new-tv", "DHCPACK");
    db.prepare("INSERT INTO client_name_cache VALUES (?, ?, 1)").run("d0:11:22:33:44:55", "Living Room TV");
    db.prepare("INSERT INTO internal_events (time, source, event_type, outcome, client_mac, client_ip, client_name, reason) VALUES (?, 'cef', 'wifi_client_connected', 'success', ?, '192.168.1.50', 'new-tv', 'connected')")
      .run(now - 10 * M, "d0:11:22:33:44:55");
    // old device (not new)
    db.prepare("INSERT INTO dhcp_leases VALUES (?, ?, ?, ?, ?)").run(now - 5 * 24 * 60 * M, "aa:bb:cc:dd:ee:ff", "192.168.1.10", "old-pc", "DHCPACK");
    // known MAC should be excluded
    db.prepare("INSERT INTO dhcp_leases VALUES (?, ?, ?, ?, ?)").run(now - 2 * M, "ff:ee:dd:cc:bb:aa", "192.168.1.60", "known-thing", "DHCPACK");
    db.prepare(`INSERT INTO known_targets (kind, value, label, created_at) VALUES ('mac', 'ff:ee:dd:cc:bb:aa', 'known', ?)`).run(now);

    // config change events
    db.prepare("INSERT INTO internal_events (time, source, event_type, outcome, client_mac, client_ip, client_name, reason) VALUES (?, 'cef', 'config_modified', 'success', NULL, NULL, 'Unpoller', 'Unpoller made 2 changes to TV Client settings.')")
      .run(now - 15 * M);
    db.prepare("INSERT INTO internal_events (time, source, event_type, outcome, client_mac, client_ip, client_name, reason) VALUES (?, 'cef', 'network_accessed', 'success', NULL, NULL, 'Unpoller', 'Unpoller accessed UniFi Network')")
      .run(now - 16 * M);
  });

  afterEach(() => db.close());

  it("returns IP drilldown details with known flag, geo, abuse, feeds, ports and events", () => {
    const d = ipDetail(db, "198.51.100.9", (ip) => (ip === "198.51.100.9" ? ["ipsum_level4"] : null));
    expect(d.known).toBeNull();
    expect(d.geo).toMatchObject({ cc: "TL", country: "Testland", asn: "AS64500 Test Org", ptr: "host.test" });
    expect(d.abuse).toMatchObject({ score: 87, reports: 4 });
    expect(d.feedSources).toEqual(["ipsum_level4"]);
    expect(d.stats).toMatchObject({ events: 3, blocked: 2, allowed: 1, distinctPorts: 3 });
    expect(d.topPorts.map((p) => p.port).sort()).toEqual([22, 23, 443]);
    expect(d.recentEvents).toHaveLength(3);
    expect(d.recentEvents[0].clientName).toBeNull();

    const known = ipDetail(db, "203.0.113.5", () => null);
    expect(known.known).toMatchObject({ label: "friendly", kind: "ip" });
  });

  it("finds allowed traffic to risky IPs (excluding known) and counts allow events", () => {
    const r = riskyAllowed(db, {
      since: now - 60 * M,
      until: now,
      feeds: (ip) => (ip === "198.51.100.9" ? ["ipsum_level4"] : null),
      minScore: 40,
    });
    expect(r.totalAllowEvents).toBe(2);
    expect(r.rows).toHaveLength(1);
    expect(r.rows[0]).toMatchObject({ ip: "198.51.100.9", hits: 1, feedSources: ["ipsum_level4"], abuseScore: 87 });
    expect(r.rows[0].ports).toEqual([443]);
    expect(r.rows[0].protos).toEqual(["tcp"]);

    // With feeds off, AbuseIPDB score alone flags it.
    const r2 = riskyAllowed(db, { since: now - 60 * M, until: now, feeds: () => null, minScore: 40 });
    expect(r2.rows.map((x) => x.ip)).toEqual(["198.51.100.9"]);
    // High threshold excludes 87? no; benign 0 excluded always.
    const r3 = riskyAllowed(db, { since: now - 60 * M, until: now, feeds: () => null, minScore: 90 });
    expect(r3.rows).toHaveLength(0);
  });

  it("aggregates the threat map by country excluding known IPs", () => {
    const m = mapCountries(db, { since: now - 60 * M, until: now });
    expect(m.blockedTotal).toBe(2); // known 203.0.113.5 excluded
    expect(m.allowedTotal).toBe(2);
    const byCc = Object.fromEntries(m.countries.map((c) => [c.cc, c]));
    expect(byCc.TL).toMatchObject({ country: "Testland", blocked: 2, allowed: 1, total: 3 });
    expect(byCc.US).toMatchObject({ blocked: 0, allowed: 1, total: 1 });
    expect(byCc.FR).toBeUndefined();
  });

  it("lists new devices with names/IPs and excludes old or known MACs", () => {
    const devices = newDevices(db, {
      since: now - 24 * 60 * M,
      vendor: (mac) => (mac === "d0:11:22:33:44:55" ? "Acme Corp" : null),
    });
    expect(devices.map((d) => d.mac)).toEqual(["d0:11:22:33:44:55"]);
    expect(devices[0]).toMatchObject({
      name: "Living Room TV",
      hostname: "new-tv",
      ip: "192.168.1.50",
      vendor: "Acme Corp",
    });
  });

  it("returns config change timeline entries, excluding non-config events", () => {
    const changes = configChanges(db, { since: now - 60 * M });
    expect(changes).toHaveLength(1);
    expect(changes[0]).toMatchObject({
      actor: "Unpoller",
      eventType: "config_modified",
      reason: expect.stringContaining("made 2 changes"),
    });
    expect(configChanges(db, { q: "TV" })).toHaveLength(1);
    expect(configChanges(db, { q: "nothing" })).toHaveLength(0);
  });
});
