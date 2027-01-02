import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { DatabaseSync } from "node:sqlite";
import { mkdtempSync, readFileSync, rmSync, statSync, utimesSync, writeFileSync, existsSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  FirewallLogExporter,
  assessThreat,
  buildExportedEvent,
  chainFromRow,
  classifyChain,
  deriveDirection,
  deriveZones,
  matchesExportFilter,
  pruneOldExportFiles,
  rotateExportFiles,
  type FirewallEventRow,
  type ThreatLookup,
} from "./firewall-log.ts";
import type { LogExportSettings } from "../config.ts";

// node:sqlite exposes the same prepare/get/all/run surface the exporter uses,
// so the tests run on any Node version without compiling better-sqlite3.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function makeDb(): any {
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
      ip TEXT PRIMARY KEY, abuse_score INTEGER, abuse_reports INTEGER
    );
    CREATE TABLE client_name_cache (mac TEXT PRIMARY KEY, name TEXT);
  `);
  return db;
}

const NO_LOOKUP: ThreatLookup = {
  feeds: () => null,
  abuse: () => undefined,
};

function iptablesRow(over: Partial<FirewallEventRow> = {}): FirewallEventRow {
  return {
    id: 1,
    time: Date.parse("2027-01-02T09:00:00.000Z"),
    rule: "Block All Traffic",
    action: "deny",
    event_type: null,
    message_type: null,
    client_mac: null,
    src_ip: "162.219.178.250",
    src_port: 24314,
    dst_ip: "83.253.187.68",
    dst_port: 23,
    proto: "TCP",
    vap: null,
    rssi: null,
    reason: null,
    raw_json: JSON.stringify({
      src: "162.219.178.250",
      dst: "83.253.187.68",
      spt: 24314,
      dpt: 23,
      proto: "TCP",
      rule: "Block All Traffic",
      action: "deny",
      descr: "[WAN_LOCAL]Block All Traffic",
      in: "eth3",
      out: null,
      client_mac: null,
    }),
    ...over,
  };
}

function cefRow(over: Partial<FirewallEventRow> = {}): FirewallEventRow {
  return {
    id: 2,
    time: Date.parse("2027-01-02T09:05:00.000Z"),
    rule: "Allow IoT to Internet",
    action: "allow",
    event_type: "allowed_by_firewall",
    message_type: "UNIFI_CEF_FIREWALL",
    client_mac: "aa:bb:cc:00:11:22",
    src_ip: "192.168.2.23",
    src_port: 51234,
    dst_ip: "93.184.216.34",
    dst_port: 443,
    proto: "TCP",
    vap: null,
    rssi: null,
    reason: null,
    raw_json: JSON.stringify({
      srcZone: "IoT",
      dstZone: "External",
      policyType: "ALLOW",
      policyName: "Allow IoT to Internet",
      risk: null,
      signature: null,
      signatureId: null,
      app: null,
    }),
    ...over,
  };
}

describe("assessThreat", () => {
  it("reports a feed match as score 100 without faking AbuseIPDB confidence", () => {
    const t = assessThreat({
      externalIp: "1.2.3.4",
      feedSources: ["firehol_level1"],
      abuseScore: null,
      abuseReports: null,
    });
    expect(t.level).toBe("high");
    expect(t.score).toBe(100);
    expect(t.abuseipdb_confidence).toBeNull();
    expect(t.feed_sources).toEqual(["firehol_level1"]);
    expect(t.sources).toEqual(["firehol_level1"]);
  });

  it("uses the cached AbuseIPDB confidence when no feed matches", () => {
    const t = assessThreat({
      externalIp: "1.2.3.4",
      feedSources: null,
      abuseScore: 88,
      abuseReports: 12,
    });
    expect(t.level).toBe("high");
    expect(t.score).toBe(88);
    expect(t.abuseipdb_confidence).toBe(88);
    expect(t.abuseipdb_reports).toBe(12);
    expect(t.sources).toEqual(["abuseipdb"]);
  });

  it("is unknown when there is no feed match and no cached score", () => {
    const t = assessThreat({
      externalIp: "1.2.3.4",
      feedSources: null,
      abuseScore: undefined,
      abuseReports: undefined,
    });
    expect(t.level).toBe("unknown");
    expect(t.score).toBeNull();
    expect(t.sources).toEqual([]);
  });

  it("keeps both sources when a feed and AbuseIPDB disagree", () => {
    const t = assessThreat({
      externalIp: "1.2.3.4",
      feedSources: ["spamhaus_drop"],
      abuseScore: 55,
      abuseReports: 3,
    });
    expect(t.score).toBe(100);
    expect(t.abuseipdb_confidence).toBe(55);
    expect(t.sources).toEqual(["abuseipdb", "spamhaus_drop"]);
  });
});

describe("direction and zone derivation", () => {
  it("classifies legacy iptables chains", () => {
    expect(classifyChain("WAN_LOCAL")).toEqual({ srcZone: "wan", dstZone: "router", direction: "inbound" });
    expect(classifyChain("WAN_IN")).toEqual({ srcZone: "wan", dstZone: "lan", direction: "inbound" });
    expect(classifyChain("LAN_OUT")).toEqual({ srcZone: "lan", dstZone: "wan", direction: "outbound" });
    expect(classifyChain("LAN_IN")).toEqual({ srcZone: "lan", dstZone: "lan", direction: "internal" });
    expect(classifyChain("GUEST_OUT")?.direction).toBe("outbound");
    expect(classifyChain(null)).toBeNull();
  });

  it("extracts the chain from raw_json descr", () => {
    const row = iptablesRow();
    const raw = JSON.parse(row.raw_json!);
    expect(chainFromRow(row.rule, raw)).toBe("WAN_LOCAL");
  });

  it("derives zones + inbound direction for a WAN_LOCAL block", () => {
    const row = iptablesRow();
    const raw = JSON.parse(row.raw_json!);
    const chain = chainFromRow(row.rule, raw);
    expect(deriveZones(row, raw, chain)).toEqual({ srcZone: "wan", dstZone: "router" });
    expect(deriveDirection(row, raw, chain)).toBe("inbound");
  });

  it("uses explicit CEF zones and their direction", () => {
    const row = cefRow();
    const raw = JSON.parse(row.raw_json!);
    const chain = chainFromRow(row.rule, raw);
    expect(deriveZones(row, raw, chain)).toEqual({ srcZone: "IoT", dstZone: "External" });
    expect(deriveDirection(row, raw, chain)).toBe("outbound");
  });

  it("falls back to address heuristics without zones or a chain", () => {
    const inbound = iptablesRow({
      rule: "Some custom rule",
      raw_json: "{}",
      src_ip: "162.219.178.250",
      dst_ip: "192.168.1.5",
    });
    expect(deriveDirection(inbound, {}, null)).toBe("inbound");
    const outbound = iptablesRow({
      rule: "x",
      raw_json: "{}",
      src_ip: "192.168.1.10",
      dst_ip: "1.1.1.1",
    });
    expect(deriveDirection(outbound, {}, null)).toBe("outbound");
  });
});

describe("buildExportedEvent", () => {
  it("emits the documented schema for an iptables event with a feed hit", () => {
    const row = iptablesRow();
    const lookup: ThreatLookup = {
      feeds: (ip) => (ip === "162.219.178.250" ? ["firehol_level1"] : null),
      abuse: () => undefined,
    };
    const ev = buildExportedEvent(row, lookup);
    expect(ev.schema).toBe("firesight.firewall-event.v1");
    expect(ev.time).toBe("2027-01-02T09:00:00.000Z");
    expect(ev.action).toBe("deny");
    expect(ev.direction).toBe("inbound");
    expect(ev.rule_tag).toBe("WAN_LOCAL");
    expect(ev.src_zone).toBe("wan");
    expect(ev.dst_zone).toBe("router");
    expect(ev.src_interface).toBe("eth3");
    expect(ev.src_ip).toBe("162.219.178.250");
    expect(ev.dst_port).toBe(23);
    expect(ev.threat.external_ip).toBe("162.219.178.250");
    expect(ev.threat.feed_sources).toEqual(["firehol_level1"]);
    expect(ev.threat.abuseipdb_confidence).toBeNull();
  });

  it("names the client from the name cache for CEF events", () => {
    const row = cefRow();
    const ev = buildExportedEvent(row, {
      ...NO_LOOKUP,
      clientName: (mac) => (mac === "aa:bb:cc:00:11:22" ? "Living Room Cam" : null),
    });
    expect(ev.client_name).toBe("Living Room Cam");
    expect(ev.direction).toBe("outbound");
    expect(ev.threat.external_ip).toBe("93.184.216.34");
  });

  it("does not treat a private-only event as having an external IP", () => {
    const row = cefRow({ src_ip: "192.168.2.23", dst_ip: "192.168.6.5", raw_json: JSON.stringify({ srcZone: "IoT", dstZone: "Internal" }) });
    const ev = buildExportedEvent(row, NO_LOOKUP);
    expect(ev.threat.external_ip).toBeNull();
    expect(ev.threat.level).toBe("unknown");
    expect(ev.direction).toBe("internal");
  });
});

describe("matchesExportFilter", () => {
  const base: LogExportSettings["actions"] = [];
  const cfg = { actions: base, directions: [], minThreatScore: 0 };
  const high = buildExportedEvent(
    iptablesRow(),
    {
      feeds: () => ["firehol_level1"],
      abuse: () => undefined,
    },
  );
  const allowed = buildExportedEvent(cefRow(), NO_LOOKUP);

  it("matches everything with empty filters", () => {
    expect(matchesExportFilter(high, cfg)).toBe(true);
    expect(matchesExportFilter(allowed, cfg)).toBe(true);
  });

  it("filters by action", () => {
    expect(matchesExportFilter(high, { ...cfg, actions: ["allow"] })).toBe(false);
    expect(matchesExportFilter(high, { ...cfg, actions: ["deny"] })).toBe(true);
    expect(matchesExportFilter(allowed, { ...cfg, actions: ["allow"] })).toBe(true);
  });

  it("filters by direction", () => {
    expect(matchesExportFilter(high, { ...cfg, directions: ["outbound"] })).toBe(false);
    expect(matchesExportFilter(high, { ...cfg, directions: ["inbound"] })).toBe(true);
  });

  it("filters by minimum threat score (unknown scores are dropped)", () => {
    expect(matchesExportFilter(high, { ...cfg, minThreatScore: 50 })).toBe(true);
    expect(matchesExportFilter(allowed, { ...cfg, minThreatScore: 50 })).toBe(false);
    expect(matchesExportFilter(allowed, { ...cfg, minThreatScore: 0 })).toBe(true);
  });
});

describe("rotation", () => {
  let dir: string;
  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "firesight-export-"));
  });
  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it("shifts generations and keeps only maxFiles total", () => {
    const base = join(dir, "events.jsonl");
    writeFileSync(base, "current\n");
    writeFileSync(`${base}.1`, "one\n");
    writeFileSync(`${base}.2`, "two\n");

    rotateExportFiles(dir, "events.jsonl", 3);

    // Total 3 files kept: current (.1 after rotation) + 2 older generations.
    // The oldest generation ("two") is dropped.
    expect(readFileSync(`${base}.2`, "utf8")).toBe("one\n");
    expect(readFileSync(`${base}.1`, "utf8")).toBe("current\n");
    expect(existsSync(base)).toBe(false);
    expect(readdirSync(dir).sort()).toEqual(["events.jsonl.1", "events.jsonl.2"]);

    writeFileSync(base, "next\n");
    rotateExportFiles(dir, "events.jsonl", 3);
    expect(readFileSync(`${base}.2`, "utf8")).toBe("current\n");
    expect(readFileSync(`${base}.1`, "utf8")).toBe("next\n");
  });

  it("truncates the current file when maxFiles is 1", () => {
    const base = join(dir, "events.jsonl");
    writeFileSync(base, "data\n");
    rotateExportFiles(dir, "events.jsonl", 1);
    expect(existsSync(base)).toBe(true);
    expect(statSync(base).size).toBe(0);
  });

  it("prunes rotated files older than the retention window but keeps the current file", () => {
    const base = join(dir, "events.jsonl");
    writeFileSync(base, "current\n");
    writeFileSync(`${base}.1`, "old\n");
    const old = (Date.now() - 40 * 86_400_000) / 1000;
    utimesSync(`${base}.1`, old, old);

    const removed = pruneOldExportFiles(dir, "events.jsonl", 30);
    expect(removed).toBe(1);
    expect(existsSync(`${base}.1`)).toBe(false);
    expect(existsSync(base)).toBe(true);
  });
});

describe("FirewallLogExporter", () => {
  let dir: string;
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let db: any;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "firesight-exporter-"));
    db = makeDb();
  });
  afterEach(() => {
    db.close();
    rmSync(dir, { recursive: true, force: true });
  });

  function cfg(over: Partial<LogExportSettings> = {}): LogExportSettings {
    return {
      enabled: true,
      dir,
      fileName: "firewall-events.jsonl",
      actions: [],
      directions: [],
      minThreatScore: 0,
      maxFileMb: 1,
      maxFiles: 3,
      retentionDays: 0,
      collapseDuplicates: true,
      ...over,
    };
  }

  function insertRow(row: FirewallEventRow) {
    db.prepare(`
      INSERT INTO firewall_events
        (time, rule, action, event_type, message_type, client_mac, src_ip, src_port, dst_ip, dst_port, proto, vap, rssi, reason, raw_json)
      VALUES
        (@time, @rule, @action, @event_type, @message_type, @client_mac, @src_ip, @src_port, @dst_ip, @dst_port, @proto, @vap, @rssi, @reason, @raw_json)
    `).run({
      time: row.time, rule: row.rule, action: row.action, event_type: row.event_type, message_type: row.message_type,
      client_mac: row.client_mac, src_ip: row.src_ip, src_port: row.src_port, dst_ip: row.dst_ip, dst_port: row.dst_port,
      proto: row.proto, vap: row.vap, rssi: row.rssi, reason: row.reason, raw_json: row.raw_json,
    });
    return Number((db.prepare("SELECT MAX(id) AS id FROM firewall_events").get() as { id: number }).id);
  }

  it("writes only events that arrive after the first tick and applies filters", () => {
    db.prepare("INSERT INTO ip_enrichment (ip, abuse_score, abuse_reports) VALUES ('93.184.216.34', 42, 7)").run();
    const exporter = new FirewallLogExporter({
      db,
      getConfig: () => cfg(),
      threatFeeds: { lookup: (ip) => (ip === "162.219.178.250" ? ["firehol_level1"] : null) },
      tickMs: 60_000,
      logger: { info: () => {}, warn: () => {} },
    });

    // First tick establishes the cursor at the current end of the table.
    insertRow(iptablesRow());
    expect(exporter.tick()).toBe(0);

    insertRow(iptablesRow());
    insertRow(cefRow());
    const written = exporter.tick();
    expect(written).toBe(2);

    const file = join(dir, "firewall-events.jsonl");
    const lines = readFileSync(file, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    expect(lines).toHaveLength(2);

    const inbound = lines.find((l) => l.event_id === 2)!;
    expect(inbound.direction).toBe("inbound");
    expect(inbound.threat.feed_sources).toEqual(["firehol_level1"]);
    expect(inbound.threat.score).toBe(100);

    const outbound = lines.find((l) => l.event_id === 3)!;
    expect(outbound.action).toBe("allow");
    expect(outbound.direction).toBe("outbound");
    expect(outbound.threat.score).toBe(42);
    expect(outbound.threat.sources).toEqual(["abuseipdb"]);

    // Second tick with no new rows writes nothing and does not duplicate.
    expect(exporter.tick()).toBe(0);
    expect(readFileSync(file, "utf8").trim().split("\n")).toHaveLength(2);
  });

  it("applies action and direction filters", () => {
    const exporter = new FirewallLogExporter({
      db,
      getConfig: () => cfg({ actions: ["allow"], directions: ["outbound"] }),
      threatFeeds: { lookup: () => null },
      tickMs: 60_000,
      logger: { info: () => {}, warn: () => {} },
    });
    exporter.tick();
    insertRow(iptablesRow());
    insertRow(cefRow());
    expect(exporter.tick()).toBe(1);
    const lines = readFileSync(join(dir, "firewall-events.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
    expect(lines).toHaveLength(1);
    expect(lines[0].action).toBe("allow");
    expect(exporter.status().filtered).toBe(1);
  });

  it("advances the cursor without writing while disabled, and resumes cleanly", () => {
    let enabled = false;
    const exporter = new FirewallLogExporter({
      db,
      getConfig: () => cfg({ enabled }),
      threatFeeds: { lookup: () => null },
      tickMs: 60_000,
      logger: { info: () => {}, warn: () => {} },
    });
    insertRow(iptablesRow());
    expect(exporter.tick()).toBe(0);
    expect(existsSync(join(dir, "firewall-events.jsonl"))).toBe(false);

    enabled = true;
    exporter.tick(); // cursor already at the last row — nothing to write
    expect(existsSync(join(dir, "firewall-events.jsonl"))).toBe(false);

    insertRow(cefRow());
    expect(exporter.tick()).toBe(1);
    expect(existsSync(join(dir, "firewall-events.jsonl"))).toBe(true);
  });

  it("persists its cursor so a new instance resumes without gaps or duplicates", () => {
    const mk = () =>
      new FirewallLogExporter({
        db,
        getConfig: () => cfg(),
        threatFeeds: { lookup: () => null },
        tickMs: 60_000,
        logger: { info: () => {}, warn: () => {} },
      });
    const first = mk();
    first.tick();
    insertRow(iptablesRow());
    expect(first.tick()).toBe(1);

    const second = mk();
    expect(second.tick()).toBe(0);
    insertRow(cefRow());
    expect(second.tick()).toBe(1);

    const file = join(dir, "firewall-events.jsonl");
    const lines = readFileSync(file, "utf8").trim().split("\n").map((l) => JSON.parse(l));
    expect(lines).toHaveLength(2);
  });

  it("collapses identical per-packet rows into one line with count and kind", () => {
    const exporter = new FirewallLogExporter({
      db,
      getConfig: () => cfg(),
      threatFeeds: { lookup: () => null },
      tickMs: 60_000,
      logger: { info: () => {}, warn: () => {} },
    });
    exporter.tick(); // cursor at current end
    const a = iptablesRow();
    insertRow(a);
    insertRow(a);
    insertRow(a);
    insertRow(cefRow()); // different kind/fields → its own line
    expect(exporter.tick()).toBe(2);
    const lines = readFileSync(join(dir, "firewall-events.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
    expect(lines).toHaveLength(2);
    const ipt = lines.find((l) => l.kind === "iptables")!;
    expect(ipt.count).toBe(3);
    expect(ipt.rule).toBe("Block All Traffic");
    const cef = lines.find((l) => l.kind === "cef")!;
    expect(cef.count).toBe(1);
    expect(cef.action).toBe("allow");
    expect(exporter.status().collapsed).toBe(2);
  });

  it("keeps duplicate rows separate when collapseDuplicates is off", () => {
    const exporter = new FirewallLogExporter({
      db,
      getConfig: () => cfg({ collapseDuplicates: false }),
      threatFeeds: { lookup: () => null },
      tickMs: 60_000,
      logger: { info: () => {}, warn: () => {} },
    });
    exporter.tick();
    const row = iptablesRow();
    insertRow(row);
    insertRow(row);
    expect(exporter.tick()).toBe(2);
    const lines = readFileSync(join(dir, "firewall-events.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
    expect(lines).toHaveLength(2);
    expect(lines.every((l) => l.count === 1 && l.kind === "iptables")).toBe(true);
    expect(exporter.status().collapsed).toBe(0);
  });

  it("excludes STA-TRACKER association rows from the export", () => {
    const exporter = new FirewallLogExporter({
      db,
      getConfig: () => cfg(),
      threatFeeds: { lookup: () => null },
      tickMs: 60_000,
      logger: { info: () => {}, warn: () => {} },
    });
    exporter.tick(); // cursor at current end
    insertRow({
      ...iptablesRow(),
      rule: "STA-TRACKER",
      action: "success",
      message_type: "STA_ASSOC_TRACKER",
      event_type: "association",
      src_ip: null,
      src_port: null,
      dst_ip: null,
      dst_port: null,
      proto: null,
      raw_json: JSON.stringify({ message_type: "STA_ASSOC_TRACKER", event_type: "association" }),
    });
    insertRow(iptablesRow());
    const written = exporter.tick();
    expect(written).toBe(1);
    const lines = readFileSync(join(dir, "firewall-events.jsonl"), "utf8").trim().split("\n").map((l) => JSON.parse(l));
    expect(lines).toHaveLength(1);
    expect(lines[0].direction).toBe("inbound");
    expect(lines[0].rule).toBe("Block All Traffic");
    expect(exporter.status().filtered).toBe(1);
  });

  it("rotates when the current file would exceed maxFileMb", () => {
    // 1 MB cap and big-ish lines: fill the current file close to the cap first.
    const base = join(dir, "firewall-events.jsonl");
    writeFileSync(base, "x".repeat(1024 * 1024 - 10) + "\n");

    const exporter = new FirewallLogExporter({
      db,
      getConfig: () => cfg({ maxFiles: 3 }),
      threatFeeds: { lookup: () => null },
      tickMs: 60_000,
      logger: { info: () => {}, warn: () => {} },
    });
    exporter.tick(); // sets cursor, writes nothing
    insertRow(iptablesRow());
    expect(exporter.tick()).toBe(1);

    expect(readFileSync(`${base}.1`, "utf8")).toContain("x".repeat(100));
    const lines = readFileSync(base, "utf8").trim().split("\n");
    expect(lines).toHaveLength(1);
    expect(JSON.parse(lines[0]).event_id).toBeGreaterThan(0);
    expect(exporter.status().rotated).toBe(1);
  });
});
