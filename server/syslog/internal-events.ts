// Extracts non-firewall internal events from UniFi syslog lines:
//   - UniFi Network 10.x/11.x CEF client + audit events (roams, connects,
//     disconnects, "Network Accessed" admin logins) — CEF firewall lines are
//     handled by unifi-firewall.ts instead.
//   - Access-point hostapd 802.11 client lifecycle lines (authenticated,
//     associated, disassociated, deauthenticated, PSK mismatch).
//
// STA-TRACKER JSON blobs and DHCP leases have their own tables
// (wifi_auth_events / dhcp_leases); the Internal events API merges all of
// these sources together.

import type Database from "better-sqlite3";
import type { ParsedSyslog } from "./parser.ts";

export type InternalEventInsert = {
  time: number;
  host: string;
  source: "cef" | "hostapd";
  event_type: string;
  outcome: "success" | "failure" | "info";
  client_mac: string | null;
  client_ip: string | null;
  client_name: string | null;
  vap: string | null;
  rssi: number | null;
  reason: string | null;
  raw_json: string | null;
};

const MAC = "[0-9a-f]{2}(?::[0-9a-f]{2}){5}";
const RE_MAC = new RegExp(MAC, "i");

function slug(s: string): string {
  return s
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "");
}

function num(v: unknown): number | null {
  if (v === null || v === undefined || v === "") return null;
  const n = Number(v);
  return Number.isFinite(n) ? n : null;
}

function str(v: unknown): string | null {
  if (typeof v !== "string") return null;
  const s = v.trim();
  return s ? s : null;
}

// CEF header: CEF:Version|Vendor|Product|DevVersion|SignatureID|Name|Severity|Extensions
const RE_CEF = /^CEF:(\d+)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(.*)$/;

/** Split a CEF extension string into key → value. `msg` runs to the end. */
export function parseCefExtensions(ext: string): Record<string, string> {
  const out: Record<string, string> = {};
  const re = /(?:^|\s)([A-Za-z][A-Za-z0-9_]*)=/g;
  const parts: Array<{ key: string; start: number; valueStart: number }> = [];
  let m: RegExpExecArray | null;
  while ((m = re.exec(ext))) {
    parts.push({ key: m[1], start: m.index, valueStart: m.index + m[0].length });
  }
  for (let i = 0; i < parts.length; i++) {
    const p = parts[i];
    const end = i + 1 < parts.length ? parts[i + 1].start : ext.length;
    out[p.key] = ext.slice(p.valueStart, end).trim();
  }
  return out;
}

function extractCef(parsed: ParsedSyslog): InternalEventInsert | null {
  // CEF firewall/security events are parsed into firewall_events instead.
  if (parsed.isFirewall) return null;
  const m = parsed.message.match(RE_CEF);
  if (!m) return null;

  const sigId = m[5].trim();
  const name = m[6].trim();
  const ext = parseCefExtensions(m[8] ?? "");
  const category = (ext.UNIFIcategory ?? "").trim();

  const eventType = slug(name);
  if (!eventType) return null;

  let cat: "wifi" | "audit" | "system" = "system";
  if (/client devices/i.test(category)) cat = "wifi";
  else if (/audit/i.test(category)) cat = "audit";

  const lowerName = name.toLowerCase();
  const outcome: InternalEventInsert["outcome"] = /fail|blocked|denied|error/.test(lowerName)
    ? "failure"
    : /disconnected/.test(lowerName)
      ? "info"
      : /connected|roamed|accessed/.test(lowerName)
        ? "success"
        : "info";

  const macRaw = ext.UNIFIclientMac ?? ext.UNIFIclientMacAddress ?? null;
  const mac = macRaw && RE_MAC.test(macRaw) ? macRaw.toLowerCase() : null;

  return {
    time: parsed.time,
    host: parsed.host,
    source: "cef",
    event_type: eventType,
    outcome: cat === "audit" ? "success" : outcome,
    client_mac: mac,
    client_ip: str(ext.UNIFIclientIp) ?? str(ext.src),
    client_name: str(ext.UNIFIclientAlias) ?? str(ext.UNIFIclientHostname) ?? str(ext.UNIFIadmin),
    vap: str(ext.UNIFIwifiName),
    rssi: num(ext.UNIFIWiFiRssi) ?? num(ext.UNIFIlastConnectedToWiFiRssi),
    reason: str(ext.msg),
    raw_json: JSON.stringify({ signatureId: sigId, name, category, ...ext }),
  };
}

const HOSTAPD_PATTERNS: Array<{
  re: RegExp;
  eventType: string;
  outcome: InternalEventInsert["outcome"];
  reason?: (m: RegExpMatchArray) => string | null;
}> = [
  {
    re: new RegExp(`STA\\s+(${MAC})\\s+IEEE 802\\.11:\\s+authenticated`, "i"),
    eventType: "sta_auth_success",
    outcome: "success",
  },
  {
    re: new RegExp(`STA\\s+(${MAC})\\s+IEEE 802\\.11:\\s+associated(?:\\s+\\(aid\\s+\\d+\\))?`, "i"),
    eventType: "sta_associated",
    outcome: "success",
  },
  {
    re: new RegExp(`STA\\s+(${MAC})\\s+IEEE 802\\.11:\\s+deauthenticated(?:\\s+(\\([^)]*\\)|.*))?`, "i"),
    eventType: "sta_deauth",
    outcome: "info",
    reason: (m) => trimHostapdReason(m[2]),
  },
  {
    re: new RegExp(`STA\\s+(${MAC})\\s+IEEE 802\\.11:\\s+disassociated(?:\\s+(\\([^)]*\\)|.*))?`, "i"),
    eventType: "sta_disassoc",
    outcome: "info",
    reason: (m) => trimHostapdReason(m[2]),
  },
  {
    re: new RegExp(`AP-STA-POSSIBLE-PSK-MISMATCH\\s+(${MAC})`, "i"),
    eventType: "sta_auth_failure",
    outcome: "failure",
    reason: () => "Possible PSK mismatch",
  },
];

function trimHostapdReason(raw: string | undefined): string | null {
  if (!raw) return null;
  const s = raw.replace(/^due to\s+/i, "").replace(/\s*\([^)]*\)\s*$/, "").trim();
  return s || null;
}

function extractHostapd(parsed: ParsedSyslog): InternalEventInsert | null {
  const msg = parsed.message;
  for (const p of HOSTAPD_PATTERNS) {
    const m = msg.match(p.re);
    if (!m) continue;
    const mac = m[1].toLowerCase();
    const vapMatch = msg.match(/^(wifi\d+ap\d+)\s*:/i);
    return {
      time: parsed.time,
      host: parsed.host,
      source: "hostapd",
      event_type: p.eventType,
      outcome: p.outcome,
      client_mac: mac,
      client_ip: null,
      client_name: null,
      vap: vapMatch ? vapMatch[1] : null,
      rssi: null,
      reason: p.reason ? p.reason(m) : null,
      raw_json: JSON.stringify({ message: msg }),
    };
  }
  return null;
}

/** Parse a syslog line into an internal event, or null when it isn't one. */
export function extractInternalEvent(parsed: ParsedSyslog): InternalEventInsert | null {
  if (parsed.isFirewall) return null;
  if (parsed.appname === "unifi-cef") return extractCef(parsed);
  if (parsed.appname === "hostapd") return extractHostapd(parsed);
  return null;
}

export function makeInternalEventInsert(db: Database.Database) {
  return db.prepare(
    `INSERT INTO internal_events
      (syslog_id, time, host, source, event_type, outcome, client_mac, client_ip,
       client_name, vap, rssi, reason, raw_json)
     VALUES
      (@syslog_id, @time, @host, @source, @event_type, @outcome, @client_mac, @client_ip,
       @client_name, @vap, @rssi, @reason, @raw_json)`,
  );
}
