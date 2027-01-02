import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { DatabaseSync } from "node:sqlite";

import { analytics } from "./analytics.ts";

describe("analytics", () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let db: any;
  const now = Date.now();
  const H = 3_600_000;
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
      CREATE TABLE ip_enrichment (ip TEXT PRIMARY KEY, cc TEXT, country TEXT);
      CREATE TABLE known_targets (
        id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, value TEXT, label TEXT, note TEXT, created_at INTEGER
      );
    `);
    const insGeo = db.prepare("INSERT INTO ip_enrichment (ip, cc, country) VALUES (?, ?, ?)");
    insGeo.run("162.219.178.250", "RU", "Russia");
    insGeo.run("109.205.211.45", "NL", "Netherlands");
    insGeo.run("93.184.216.34", "US", "United States");
    const ins = db.prepare(`INSERT INTO firewall_events
      (time, rule, action, event_type, message_type, client_mac, src_ip, src_port, dst_ip, dst_port, proto, raw_json)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);

    // Old attacker: started 2 days ago (not "new"), 5 hits inside the 1h
    // window across 3 ports.
    ins.run(now - 48 * H, "Block All Traffic", "deny", null, null, null, "162.219.178.250", 4444, "83.253.187.68", 23, "TCP", null);
    ins.run(now - 30 * H, "Block All Traffic", "deny", null, null, null, "162.219.178.250", 4445, "83.253.187.68", 22, "TCP", null);
    // Previous 1h window row (for week-over-week comparison / previous countries).
    ins.run(now - 90 * M, "Block All Traffic", "deny", null, null, null, "162.219.178.250", 4446, "83.253.187.68", 23, "TCP", null);
    ins.run(now - 10 * M, "Block All Traffic", "deny", null, null, null, "162.219.178.250", 4447, "83.253.187.68", 23, "TCP", null);
    ins.run(now - 9 * M, "Block All Traffic", "deny", null, null, null, "162.219.178.250", 4448, "83.253.187.68", 23, "TCP", null);
    ins.run(now - 8 * M, "Block All Traffic", "deny", null, null, null, "162.219.178.250", 4446, "83.253.187.68", 23, "TCP", null);
    ins.run(now - 7 * M, "Block All Traffic", "deny", null, null, null, "162.219.178.250", 4450, "83.253.187.68", 22, "TCP", null);
    ins.run(now - 6 * M, "Block All Traffic", "deny", null, null, null, "162.219.178.250", 4451, "83.253.187.68", 3306, "TCP", null);

    // New attacker: first seen 30 minutes ago, 2 hits, 1 port.
    ins.run(now - 30 * M, "Block All Traffic", "deny", null, null, null, "109.205.211.45", 5555, "83.253.187.68", 23, "TCP", null);
    ins.run(now - 20 * M, "Block All Traffic", "deny", null, null, null, "109.205.211.45", 5556, "83.253.187.68", 23, "TCP", null);

    // Allowed CEF event (non-STA) with external dst.
    ins.run(now - 5 * M, "Allow IoT to Internet", "allow", "wifi_client_allowed", "UNIFI_CEF_FIREWALL", "aa:bb:cc:dd:ee:ff", "192.168.2.23", 51000, "93.184.216.34", 443, "TCP", null);

    // STA-TRACKER row in the same table must be ignored everywhere.
    ins.run(now - 3 * M, "STA-TRACKER", "success", "association", "STA_ASSOC_TRACKER", "aa:bb:cc:dd:ee:ff", null, null, null, null, null, null);

    // Private/LAN source (from allowed row above is 192.168.2.23) should never appear as external source.
  });

  afterEach(() => {
    db.close();
  });

  it("summarizes top talkers, repeat offenders, ports, rules and new sources", () => {
    const r = analytics(db, { since: now - H, until: now + 1000 });
    expect(r.window.since).toBe(now - H);

    // Totals exclude the STA row; in the 1h window: 5 old attacker hits +
    // 2 new attacker hits + 1 allowed CEF row = 8 events.
    expect(r.totals.events).toBe(8);
    expect(r.totals.blocked).toBe(7);
    expect(r.totals.externalSources).toBe(2);

    expect(r.topTalkers.map((t) => t.ip)).toEqual(["162.219.178.250", "109.205.211.45"]);
    expect(r.topTalkers[0].hits).toBe(5);
    expect(r.topTalkers[0].distinctPorts).toBe(3);

    // Repeat offenders require >=2 distinct ports (old attacker alone)
    expect(r.repeatOffenders.map((t) => t.ip)).toEqual(["162.219.178.250"]);

    // New sources = first ever appearance within 24h of `until`
    expect(r.newSources.map((s) => s.ip)).toEqual(["109.205.211.45"]);
    expect(r.totals.newSources).toBe(1);

    expect(r.topPorts[0]).toMatchObject({ port: 23, proto: "tcp", hits: 5, prevHits: 1 });
    expect(r.topRules[0]).toMatchObject({ rule: "Block All Traffic", action: "deny", hits: 7 });
    expect(r.topRules.some((x) => x.rule === "STA-TRACKER")).toBe(false);

    // Week-over-week context: previous window had 1 RU blocked hit; NL is new.
    expect(r.previous.events).toBe(1);
    expect(r.previous.blocked).toBe(1);
    expect(r.newCountries.map((c) => c.cc)).toEqual(["NL"]);
    expect(r.newCountries[0].hits).toBe(2);
  });

  it("excludes known/trusted IPs from source lists, countries and counts", () => {
    db.prepare("INSERT INTO known_targets (kind, value, label, created_at) VALUES ('ip', ?, 'work scanner', ?)")
      .run("162.219.178.250", now);
    const r = analytics(db, { since: now - H, until: now + 1000 });
    expect(r.topTalkers.map((t) => t.ip)).toEqual(["109.205.211.45"]);
    expect(r.totals.externalSources).toBe(1);
    expect(r.newCountries.map((c) => c.cc)).toEqual(["NL"]);
    expect(r.totals.events).toBe(8); // raw totals still count events
  });

  it("honours the time window and newWithinMs", () => {
    const short = analytics(db, { since: now - 15 * M, until: now + 1000 });
    // Only the 5 latest attacker hits fall in the 15m window (none of the allow row at -5m? yes allow at -5m too → 6 events).
    expect(short.totals.events).toBe(6);
    expect(short.topTalkers.map((t) => t.ip)).toEqual(["162.219.178.250"]);

    const wideNew = analytics(db, { since: now - H, until: now + 1000, newWithinMs: 60 * H });
    // With a 60h "new" window both external attackers count as new.
    expect(wideNew.newSources.map((s) => s.ip).sort()).toEqual(["109.205.211.45", "162.219.178.250"]);
  });
});
