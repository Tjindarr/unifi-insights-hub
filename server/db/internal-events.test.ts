import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { DatabaseSync } from "node:sqlite";

import {
  categoriseInternal,
  internalEventBuckets,
  internalEvents,
} from "./internal-events.ts";

const T = Date.parse("2027-01-02T10:00:00.000Z");

describe("categoriseInternal", () => {
  it("maps CEF/hostapd/STA/DHCP event types consistently", () => {
    expect(categoriseInternal("wifi_client_roamed", "success")).toBe("roam");
    expect(categoriseInternal("wifi_client_connected", "success")).toBe("connect");
    expect(categoriseInternal("wifi_client_disconnected", "info")).toBe("disconnect");
    expect(categoriseInternal("sta_associated", "success")).toBe("connect");
    expect(categoriseInternal("sta_auth_success", "success")).toBe("auth-success");
    expect(categoriseInternal("sta_authenticated", "success")).toBe("auth-success");
    expect(categoriseInternal("sta_disassoc", "info")).toBe("disconnect");
    expect(categoriseInternal("sta_deauth", "info")).toBe("disconnect");
    expect(categoriseInternal("sta_auth_failure", "failure")).toBe("auth-failure");
    expect(categoriseInternal("sta_roam", "success")).toBe("roam");
    expect(categoriseInternal("soft failure", "success")).toBe("auth-failure");
    expect(categoriseInternal("association", "success")).toBe("connect");
    expect(categoriseInternal("sta_leave", "success")).toBe("disconnect");
    expect(categoriseInternal("success", "success")).toBe("auth-success");
    expect(categoriseInternal("network_accessed", "success")).toBe("other");
    expect(categoriseInternal("dhcp_ack", "info")).toBe("other");
  });
});

describe("internalEvents / internalEventBuckets (merged sources)", () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let db: any;

  beforeEach(() => {
    db = new DatabaseSync(":memory:");
    db.exec(`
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
      CREATE TABLE client_name_cache (mac TEXT PRIMARY KEY, name TEXT NOT NULL);
    `);
    db.prepare("INSERT INTO client_name_cache (mac, name) VALUES (?, ?)").run("aa:bb:cc:dd:ee:ff", "Watch");

    const ie = db.prepare(`INSERT INTO internal_events
      (time, host, source, event_type, outcome, client_mac, client_ip, client_name, vap, rssi, reason, raw_json)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);
    ie.run(T + 1000, "Berget-UDR7", "cef", "wifi_client_roamed", "success", "f0:d7:93:13:59:17", "172.16.10.124", "Ella iPhone", "Berget", -72, "roamed", JSON.stringify({ UNIFIlastConnectedToDeviceName: "AC SHD", UNIFIconnectedToDeviceName: "U7 Pro XG" }));
    ie.run(T + 2000, "Berget-UDR7", "cef", "network_accessed", "success", null, "172.16.10.183", "Unpoller", null, null, "accessed", JSON.stringify({ UNIFIadmin: "Unpoller" }));
    ie.run(T + 3000, "U7ProXG", "hostapd", "sta_auth_success", "success", "aa:bb:cc:dd:ee:ff", null, null, "wifi1ap2", null, null, null);

    const w = db.prepare(`INSERT INTO wifi_auth_events
      (time, mac, vap, event_type, message_type, assoc_status, auth_failures, rssi, reason_code, reason)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);
    w.run(T + 4000, "aa:bb:cc:dd:ee:ff", "wifi0ap0", "association", "STA_ASSOC_TRACKER", 1, 0, -60, null, null);
    w.run(T + 5000, "aa:bb:cc:dd:ee:ff", "wifi1ap3", "failure", "STA_ASSOC_TRACKER", 0, 2, null, "15", "4-way handshake timeout");

    db.prepare("INSERT INTO dhcp_leases (time, mac, ip, hostname, op) VALUES (?, ?, ?, ?, ?)")
      .run(T + 6000, "22:c0:6c:f3:01:b0", "172.16.10.51", "Watch", "DHCPACK");
  });

  afterEach(() => {
    db.close();
  });

  it("merges all sources, newest first, with categories and resolved names", () => {
    const rows = internalEvents(db, { since: T, limit: 100 });
    expect(rows.map((r) => r.source)).toEqual(["dhcp", "sta-tracker", "sta-tracker", "hostapd", "cef", "cef"]);
    expect(rows.map((r) => r.time)).toEqual([T + 6000, T + 5000, T + 4000, T + 3000, T + 2000, T + 1000]);

    const byEvent = new Map(rows.map((r) => [r.event_type, r]));
    expect(byEvent.get("wifi_client_roamed")!.category).toBe("roam");
    expect(byEvent.get("wifi_client_roamed")!.outcome).toBe("success");
    expect(byEvent.get("network_accessed")!.category).toBe("other");
    expect(byEvent.get("sta_auth_success")!.category).toBe("auth-success");
    expect(byEvent.get("sta_auth_success")!.client_name).toBe("Watch"); // joined from client_name_cache
    expect(byEvent.get("association")!.category).toBe("connect");
    expect(byEvent.get("failure")!.category).toBe("auth-failure");
    expect(byEvent.get("failure")!.client_name).toBe("Watch");
    expect(byEvent.get("dhcp_ack")!.category).toBe("other");
    expect(byEvent.get("dhcp_ack")!.client_ip).toBe("172.16.10.51");
    expect(byEvent.get("dhcp_ack")!.client_name).toBe("Watch");
  });

  it("filters by category, query text, time window and limit", () => {
    expect(internalEvents(db, { category: "auth-failure" }).map((r) => r.event_type)).toEqual(["failure"]);
    expect(internalEvents(db, { category: "roam" }).map((r) => r.event_type)).toEqual(["wifi_client_roamed"]);
    expect(internalEvents(db, { category: "connect" }).map((r) => r.event_type)).toEqual(["association"]);

    const q = internalEvents(db, { q: "ella" });
    expect(q).toHaveLength(1);
    expect(q[0].event_type).toBe("wifi_client_roamed");
    expect(internalEvents(db, { q: "172.16.10.183" })[0].event_type).toBe("network_accessed");
    expect(internalEvents(db, { q: "wifi1ap2" })[0].event_type).toBe("sta_auth_success");

    expect(internalEvents(db, { since: T + 4000 }).map((r) => r.time)).toEqual([T + 6000, T + 5000, T + 4000]);
    expect(internalEvents(db, { until: T + 2000 }).map((r) => r.time)).toEqual([T + 2000, T + 1000]);
    expect(internalEvents(db, { limit: 2 })).toHaveLength(2);
  });

  it("buckets events by category over the selected window", () => {
    const buckets = internalEventBuckets(db, {
      since: T,
      until: T + 10_000,
      bucketMs: 60_000,
    });
    expect(buckets).toHaveLength(1);
    expect(buckets[0]).toMatchObject({
      t: Math.floor(T / 60_000) * 60_000,
      connect: 1,
      disconnect: 0,
      authSuccess: 1,
      authFailure: 1,
      roam: 1,
      other: 2,
    });
  });
});
