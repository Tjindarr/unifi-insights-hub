import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { DatabaseSync } from "node:sqlite";

vi.mock("../db/queries.ts", () => ({
  upsertClientName: () => {},
}));

import { clientDetails } from "./enrichers.ts";

describe("clientDetails drilldown", () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let db: any;
  const mac = "aa:bb:cc:dd:ee:ff";
  const now = Date.now();
  const M = 60_000;

  beforeEach(() => {
    db = new DatabaseSync(":memory:");
    db.exec(`
      CREATE TABLE client_ip_history (mac TEXT, ip TEXT, time INTEGER);
      CREATE TABLE dhcp_leases (time INTEGER, mac TEXT, ip TEXT, hostname TEXT, op TEXT);
      CREATE TABLE wifi_auth_events (
        time INTEGER, mac TEXT, event_type TEXT, assoc_status INTEGER,
        auth_failures INTEGER, rssi INTEGER, reason TEXT, vap TEXT
      );
      CREATE TABLE internal_events (
        time INTEGER, client_mac TEXT, source TEXT, event_type TEXT,
        outcome TEXT, vap TEXT, rssi INTEGER, reason TEXT
      );
      CREATE TABLE firewall_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, time INTEGER, rule TEXT, action TEXT,
        event_type TEXT, message_type TEXT, client_mac TEXT,
        src_ip TEXT, dst_ip TEXT, dst_port INTEGER, proto TEXT, reason TEXT
      );
    `);
    db.prepare("INSERT INTO client_ip_history VALUES (?, ?, ?)").run(mac, "192.168.2.30", now - 90 * M);
    db.prepare("INSERT INTO client_ip_history VALUES (?, ?, ?)").run(mac, "192.168.2.30", now - 50 * M);
    db.prepare("INSERT INTO dhcp_leases VALUES (?, ?, ?, ?, ?)").run(now - 100 * M, mac, "192.168.2.30", "laptop", "DHCPDISCOVER");
    db.prepare("INSERT INTO dhcp_leases VALUES (?, ?, ?, ?, ?)").run(now - 20 * M, mac, "192.168.2.30", "laptop", "DHCPACK");
    db.prepare("INSERT INTO wifi_auth_events VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
      .run(now - 30 * M, mac, "association", 0, 0, -58, null, "Home");
    db.prepare("INSERT INTO wifi_auth_events VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
      .run(now - 25 * M, mac, "failure", 1, 2, -62, "4-way handshake timeout", "Home");
    db.prepare("INSERT INTO internal_events (time, client_mac, source, event_type, outcome, vap, rssi, reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?)")
      .run(now - 10 * M, mac, "unifi-cef", "wifi_client_connected", "success", "Home", -55, "connected");
    db.prepare("INSERT INTO firewall_events (time, rule, action, event_type, message_type, client_mac, src_ip, dst_ip, dst_port, proto, reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
      .run(now - 5 * M, "Block IoT", "deny", null, null, mac, "192.168.2.30", "1.2.3.4", 23, "TCP", null);
    // No client_mac but destination is one of the client's historical IPs.
    db.prepare("INSERT INTO firewall_events (time, rule, action, event_type, message_type, client_mac, src_ip, dst_ip, dst_port, proto, reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
      .run(now - 4 * M, "Allow LAN", "allow", null, "UNIFI_CEF_FIREWALL", null, "192.168.2.1", "192.168.2.30", 443, "TCP", null);
    // STA-TRACKER legacy row must be excluded from firewallEvents.
    db.prepare("INSERT INTO firewall_events (time, rule, action, event_type, message_type, client_mac, src_ip, dst_ip, dst_port, proto, reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
      .run(now - 3 * M, "STA-TRACKER", "success", "association", "STA_ASSOC_TRACKER", mac, null, null, null, null, null);
    // Unrelated client.
    db.prepare("INSERT INTO firewall_events (time, rule, action, event_type, message_type, client_mac, src_ip, dst_ip, dst_port, proto, reason) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
      .run(now - 2 * M, "Block All Traffic", "deny", null, null, "11:22:33:44:55:66", "9.9.9.9", "83.253.187.68", 23, "TCP", null);
  });

  afterEach(() => {
    db.close();
  });

  it("returns DHCP leases, unified Wi-Fi timeline and per-client firewall events", () => {
    const d = clientDetails(db, mac.toUpperCase());

    expect(d.mac).toBe(mac);
    expect(d.currentIp).toBe("192.168.2.30");
    expect(d.dhcpHostname).toBe("laptop");

    expect(d.dhcpLeases).toHaveLength(2);
    expect(d.dhcpLeases[0].op).toBe("DHCPACK");
    expect(d.dhcpLeases[0].hostname).toBe("laptop");

    expect(d.wifiAuth.total).toBe(2);
    expect(d.wifiAuth.failures).toBe(1);

    // Unified timeline: 3 rows, newest first (internal_events CEF row last added at -10m).
    expect(d.wifiEvents.map((e) => e.source)).toEqual(["unifi-cef", "sta-tracker", "sta-tracker"]);
    expect(d.wifiEvents[0].event_type).toBe("wifi_client_connected");

    // Firewall drilldown: MAC match + destination IP match, STA row excluded.
    expect(d.firewallEvents).toHaveLength(2);
    expect(d.firewallEvents.map((e) => e.rule).sort()).toEqual(["Allow LAN", "Block IoT"]);
    expect(d.firewallEvents.some((e) => e.rule === "STA-TRACKER")).toBe(false);
  });

  it("returns empty lists for an unknown MAC", () => {
    const d = clientDetails(db, "ff:ff:ff:ff:ff:ff");
    expect(d.dhcpLeases).toEqual([]);
    expect(d.wifiEvents).toEqual([]);
    expect(d.firewallEvents).toEqual([]);
  });
});
