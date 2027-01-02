// Extracts MAC↔IP mappings, DHCP leases, and Wi‑Fi auth events from parsed
// UniFi syslog lines, and applies an optional noise filter.

import type Database from "better-sqlite3";
import type { ParsedSyslog } from "./parser.ts";
import { upsertClientName } from "../db/queries.ts";

const DEAUTH_REASONS: Record<string, string> = {
  "1": "Unspecified",
  "2": "Previous auth no longer valid",
  "3": "Station leaving",
  "4": "Disassociated due to inactivity",
  "6": "Class 2 frame from non-auth STA",
  "7": "Class 3 frame from non-assoc STA",
  "8": "Station leaving",
  "15": "4-way handshake timeout",
  "23": "802.1X auth failed",
};

// Default chatty patterns we drop or downgrade when the noise filter is on.
// Verified against live UDR7 + U7 Pro XG + AC SHD logs: these accounted for
// ~44 % of all syslog rows with no diagnostic value. Actionable events
// (associations, auth failures, CEF, firewall) are deliberately NOT matched.
export const DEFAULT_NOISE_PATTERNS = [
  "udapi-cfg._udapi_lu_set_inform_interval",
  "smp-affinity-monitor",
  "Check and correct WiFi IRQ affinity",
  "stahtd_dump_event\\(\\): \\{\"op\":\"stat\"", // periodic stats dumps
  // systemd runs hostapd-global-check every ~15 s on the UDR7 (8 lines/min)
  "hostapd-global-check\\.service",
  // earlyoom memory stats every minute (4 lines/min)
  "^(?:mem avail:|psi (?:mem|io|cpu)\\s)",
  // Wi-Fi radio resource management scans (UDR7 APs + AC SHD scan loop)
  "^\\[info \\] scan radio=|^wevent\\.rrm_scan\\(\\)|neighbor_tick_handler\\(\\)",
  "^\\[info \\] Dispatching to handler for method=",
  "Trigger rrm scan\\(",
  // Wi-Fi driver debug chatter (mostly AC SHD)
  "FWLOG: \\[\\d+\\] (?:WHAL_ERROR_RESET_CHANNEL|WAL_DBGID_RST_STATS)",
  // mcad per-station stats
  "log_sta_anomalies\\(\\)",
  // syslog-ng reload / socket churn
  "^(?:Configuration reload (?:request received|finished)|Accepting connections; addr='AF_UNIX)",
  // hostapd crypto-handshake detail (association/auth lines stay)
  "wpa_driver_nl80211_set_key:|received EAPOL-Key frame|WPA: sending \\d/4 msg of 4-Way Handshake|pairwise key handshake completed|EAPOL-4WAY-HS-COMPLETED",
];

export type NoiseFilter = {
  enabled: boolean;
  action: "drop" | "downgrade";
  patterns: string[]; // user patterns are appended to the defaults
};

export type NoiseDecision = { drop: boolean; downgradeTo?: string };

export function applyNoiseFilter(
  parsed: ParsedSyslog,
  cfg: NoiseFilter,
): NoiseDecision {
  if (!cfg.enabled) return { drop: false };
  const all = [...DEFAULT_NOISE_PATTERNS, ...(cfg.patterns ?? [])];
  for (const p of all) {
    if (!p) continue;
    try {
      if (new RegExp(p).test(parsed.message)) {
        return cfg.action === "drop" ? { drop: true } : { drop: false, downgradeTo: "debug" };
      }
    } catch {
      // bad regex — ignore
    }
  }
  return { drop: false };
}

export type Enrichments = {
  staIp?: { mac: string; ip: string; vap: string | null };
  dhcp?: { mac: string; ip: string; hostname: string | null; op: string };
  wifiAuth?: {
    mac: string;
    vap: string | null;
    event_type: string | null;
    message_type: string | null;
    assoc_status: number | null;
    auth_failures: number | null;
    rssi: number | null;
    reason_code: string | null;
    reason: string | null;
  };
};

const MAC_RE = "([0-9a-f]{2}(?::[0-9a-f]{2}){5})";
const IP_RE = "(\\d{1,3}(?:\\.\\d{1,3}){3})";

const RE_STA_IP = new RegExp(
  `EVENT_STA_IP\\s+(\\S+):\\s+${MAC_RE}\\s*/\\s*${IP_RE}`,
  "i",
);

// dnsmasq-dhcp[pid]: DHCPACK(br0) 172.16.10.42 aa:bb:cc:dd:ee:ff client-name
const RE_DHCP = new RegExp(
  `(DHCPACK|DHCPOFFER|DHCPREQUEST|DHCPNAK)\\([^)]*\\)\\s+${IP_RE}\\s+${MAC_RE}(?:\\s+(\\S+))?`,
  "i",
);

export function extract(parsed: ParsedSyslog): Enrichments {
  const out: Enrichments = {};
  const m = parsed.message;

  // 1) Wevent EVENT_STA_IP → MAC ↔ IP mapping
  const sta = m.match(RE_STA_IP);
  if (sta) {
    out.staIp = { vap: sta[1] || null, mac: sta[2].toLowerCase(), ip: sta[3] };
  }

  // 2) dnsmasq-dhcp DHCPACK → authoritative lease
  if (/dnsmasq-dhcp|dhcpd/.test(parsed.appname) || /DHCPACK|DHCPNAK/.test(m)) {
    const d = m.match(RE_DHCP);
    if (d) {
      out.dhcp = {
        op: d[1].toUpperCase(),
        ip: d[2],
        mac: d[3].toLowerCase(),
        hostname: d[4] ?? null,
      };
    }
  }

  // 3) STA-TRACKER JSON blob
  if (parsed.appname.includes("stahtd") || /STA[-_]TRACKER|STA_ASSOC/.test(m)) {
    const start = m.indexOf("{");
    if (start >= 0) {
      try {
        const j = JSON.parse(m.slice(start)) as Record<string, unknown>;
        const mac = (j.mac as string) || "";
        if (mac) {
          const dr = j.deauth_reason as string | undefined;
          out.wifiAuth = {
            mac: mac.toLowerCase(),
            vap: (j.vap as string) ?? null,
            event_type: (j.event_type as string) ?? null,
            message_type: (j.message_type as string) ?? null,
            assoc_status: j.assoc_status != null ? Number(j.assoc_status) : null,
            auth_failures: j.wpa_auth_failures != null ? Number(j.wpa_auth_failures) : null,
            rssi: j.auth_rssi != null ? Number(j.auth_rssi) : null,
            reason_code: dr ?? null,
            reason: dr ? (DEAUTH_REASONS[dr] ?? `reason=${dr}`) : null,
          };
        }
      } catch {
        /* ignore */
      }
    }
  }

  return out;
}

export type EnricherInserts = ReturnType<typeof makeEnricherInserts>;

export function makeEnricherInserts(db: Database.Database) {
  const staIp = db.prepare(
    `INSERT INTO client_ip_history (time, mac, ip, vap, host)
     VALUES (@time, @mac, @ip, @vap, @host)`,
  );
  const dhcp = db.prepare(
    `INSERT INTO dhcp_leases (time, mac, ip, hostname, op)
     VALUES (@time, @mac, @ip, @hostname, @op)`,
  );
  const wifi = db.prepare(
    `INSERT INTO wifi_auth_events
      (time, mac, vap, event_type, message_type, assoc_status, auth_failures, rssi, reason_code, reason)
     VALUES (@time, @mac, @vap, @event_type, @message_type, @assoc_status, @auth_failures, @rssi, @reason_code, @reason)`,
  );
  return {
    apply(parsed: ParsedSyslog, e: Enrichments) {
      if (e.staIp) {
        staIp.run({
          time: parsed.time,
          mac: e.staIp.mac,
          ip: e.staIp.ip,
          vap: e.staIp.vap,
          host: parsed.host,
        });
      }
      if (e.dhcp) {
        dhcp.run({
          time: parsed.time,
          mac: e.dhcp.mac,
          ip: e.dhcp.ip,
          hostname: e.dhcp.hostname,
          op: e.dhcp.op,
        });
        // Persist DHCP-known hostnames so historical log rows can resolve the
        // MAC even when the device is no longer in the UniFi live list.
        if (e.dhcp.hostname && e.dhcp.op === "DHCPACK") {
          try { upsertClientName(db, e.dhcp.mac, e.dhcp.hostname, "dhcp", parsed.time); }
          catch { /* best-effort */ }
        }
      }
      if (e.wifiAuth) {
        wifi.run({ time: parsed.time, ...e.wifiAuth });
      }
    },
  };
}

// ---- Reads -----------------------------------------------------------------

export type ClientDetails = {
  mac: string;
  currentIp: string | null;
  dhcpHostname: string | null;
  ipHistory: { ip: string; firstSeen: number; lastSeen: number; count: number }[];
  dhcpLeases: { time: number; ip: string; hostname: string | null; op: string | null }[];
  wifiAuth: {
    total: number;
    failures: number;
    lastFailureAt: number | null;
    recent: {
      time: number;
      event_type: string | null;
      assoc_status: number | null;
      auth_failures: number | null;
      rssi: number | null;
      reason: string | null;
      vap: string | null;
    }[];
  };
  /** Unified Wi-Fi/hostapd/CEF event timeline for this client, newest first. */
  wifiEvents: {
    time: number;
    source: string;
    event_type: string | null;
    outcome: string | null;
    vap: string | null;
    rssi: number | null;
    reason: string | null;
  }[];
  /** Recent firewall rows involving this client (by MAC or any of its IPs). */
  firewallEvents: {
    id: number;
    time: number;
    rule: string | null;
    action: string | null;
    eventType: string | null;
    srcIp: string | null;
    dstIp: string | null;
    dstPort: number | null;
    proto: string | null;
    reason: string | null;
  }[];
};

export function clientDetails(db: Database.Database, mac: string): ClientDetails {
  const m = mac.toLowerCase();
  const ipHistory = db
    .prepare(
      `SELECT ip,
              MIN(time) AS firstSeen,
              MAX(time) AS lastSeen,
              COUNT(*)  AS count
         FROM client_ip_history
        WHERE mac = ?
        GROUP BY ip
        ORDER BY lastSeen DESC
        LIMIT 25`,
    )
    .all(m) as ClientDetails["ipHistory"];

  const lastDhcp = db
    .prepare(
      `SELECT ip, hostname FROM dhcp_leases
        WHERE mac = ? AND op = 'DHCPACK'
        ORDER BY time DESC LIMIT 1`,
    )
    .get(m) as { ip: string; hostname: string | null } | undefined;

  const recentAuth = db
    .prepare(
      `SELECT time, event_type, assoc_status, auth_failures, rssi, reason, vap
         FROM wifi_auth_events WHERE mac = ?
         ORDER BY time DESC LIMIT 20`,
    )
    .all(m) as ClientDetails["wifiAuth"]["recent"];

  const counts = db
    .prepare(
      `SELECT COUNT(*) AS total,
              SUM(CASE WHEN event_type = 'failure' THEN 1 ELSE 0 END) AS failures,
              MAX(CASE WHEN event_type = 'failure' THEN time ELSE NULL END) AS lastFailureAt
         FROM wifi_auth_events WHERE mac = ?`,
    )
    .get(m) as { total: number; failures: number | null; lastFailureAt: number | null };

  const dhcpLeases = db
    .prepare(
      `SELECT time, ip, hostname, op FROM dhcp_leases
        WHERE mac = ? ORDER BY time DESC LIMIT 20`,
    )
    .all(m) as ClientDetails["dhcpLeases"];

  // Unified Wi-Fi timeline: STA-TRACKER blobs + CEF/hostapd events.
  const wifiEvents = db
    .prepare(
      `SELECT time, source, event_type, outcome, vap, rssi, reason FROM (
         SELECT time, 'sta-tracker' AS source, event_type,
                CASE WHEN event_type = 'failure' THEN 'failure' ELSE 'success' END AS outcome,
                vap, rssi, reason
           FROM wifi_auth_events WHERE mac = @mac
         UNION ALL
         SELECT time, source, event_type, outcome, vap, rssi, reason
           FROM internal_events WHERE client_mac = @mac
       )
       ORDER BY time DESC LIMIT 30`,
    )
    .all({ mac: m }) as ClientDetails["wifiEvents"];

  const ips = Array.from(new Set([
    ...ipHistory.map((h) => h.ip),
    ...(lastDhcp?.ip ? [lastDhcp.ip] : []),
  ].filter(Boolean)));
  const ipClause = ips.length
    ? `OR src_ip IN (${ips.map(() => "?").join(",")}) OR dst_ip IN (${ips.map(() => "?").join(",")})`
    : "";
  const firewallEvents = db
    .prepare(
      `SELECT id, time, rule, action, event_type AS eventType,
              src_ip AS srcIp, dst_ip AS dstIp, dst_port AS dstPort, proto, reason
         FROM firewall_events
        WHERE (lower(client_mac) = ? ${ipClause})
          AND (message_type IS NULL OR message_type NOT GLOB 'STA_*')
          AND (rule IS NULL OR rule <> 'STA-TRACKER')
        ORDER BY time DESC LIMIT 25`,
    )
    .all(m, ...ips, ...ips) as ClientDetails["firewallEvents"];

  return {
    mac: m,
    currentIp: lastDhcp?.ip ?? ipHistory[0]?.ip ?? null,
    dhcpHostname: lastDhcp?.hostname ?? null,
    ipHistory,
    dhcpLeases,
    wifiAuth: {
      total: counts.total ?? 0,
      failures: counts.failures ?? 0,
      lastFailureAt: counts.lastFailureAt ?? null,
      recent: recentAuth,
    },
    wifiEvents,
    firewallEvents,
  };
}

export function pruneEnrichmentsOlderThan(db: Database.Database, days: number) {
  if (!days || days <= 0) return 0;
  const cutoff = Date.now() - days * 86400_000;
  const a = db.prepare("DELETE FROM client_ip_history WHERE time < ?").run(cutoff);
  const b = db.prepare("DELETE FROM dhcp_leases WHERE time < ?").run(cutoff);
  const c = db.prepare("DELETE FROM wifi_auth_events WHERE time < ?").run(cutoff);
  let d = { changes: 0 };
  try {
    d = db.prepare("DELETE FROM internal_events WHERE time < ?").run(cutoff);
  } catch {
    // internal_events table added later; ignore on an unmigrated DB.
  }
  return a.changes + b.changes + c.changes + d.changes;
}
