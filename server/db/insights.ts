// Read-side insight queries added for the IP drilldown, risky-allowed view,
// threat map, new-device radar and config-change timeline.

import type Database from "better-sqlite3";

import { isPrivateIp } from "../export/firewall-log.ts";
import { buildKnownMatcher, type KnownTarget } from "./known.ts";

const BLOCKED_SQL = `lower(coalesce(action,'')) IN ('block','deny','drop','reject','failure')`;
const ALLOWED_SQL = `lower(coalesce(action,'')) IN ('allow','accept','allowed','success')`;
const FW_ONLY_SQL = `(message_type IS NULL OR message_type NOT GLOB 'STA_*')
  AND (rule IS NULL OR rule <> 'STA-TRACKER')`;
const PRIVATE_SRC_SQL = `(src_ip GLOB '10.*' OR src_ip GLOB '192.168.*'
  OR src_ip GLOB '172.1[6-9].*' OR src_ip GLOB '172.2[0-9].*'
  OR src_ip GLOB '172.3[01].*' OR src_ip GLOB '127.*')`;

export type FeedLookup = (ip: string) => string[] | null;

// ---- IP drilldown ---------------------------------------------------------

export type IpDetail = {
  ip: string;
  known: KnownTarget | null;
  geo: {
    country: string | null; cc: string | null; city: string | null;
    isp: string | null; asn: string | null; org: string | null; ptr: string | null;
    fetchedAt: number | null;
  };
  abuse: { score: number | null; reports: number | null; fetchedAt: number | null };
  feedSources: string[];
  stats: {
    events: number; blocked: number; allowed: number;
    firstSeen: number | null; lastSeen: number | null; distinctPorts: number;
  };
  topPorts: { port: number; proto: string; hits: number }[];
  recentEvents: Array<{
    id: number; time: number; rule: string | null; action: string | null;
    eventType: string | null; messageType: string | null;
    srcIp: string | null; srcPort: number | null;
    dstIp: string | null; dstPort: number | null;
    proto: string | null; clientMac: string | null; clientName: string | null;
    reason: string | null;
  }>;
};

export function ipDetail(db: Database.Database, ip: string, feeds: FeedLookup): IpDetail {
  const matcher = buildKnownMatcher(db);
  const row = db
    .prepare(
      `SELECT country, cc, city, isp, asn, org, ptr, geo_fetched_at, abuse_score, abuse_reports, abuse_fetched_at
         FROM ip_enrichment WHERE ip = ?`,
    )
    .get(ip) as
    | {
        country: string | null; cc: string | null; city: string | null; isp: string | null;
        asn: string | null; org: string | null; ptr: string | null;
        geo_fetched_at: number | null; abuse_score: number | null;
        abuse_reports: number | null; abuse_fetched_at: number | null;
      }
    | undefined;

  const stats = db
    .prepare(
      `SELECT COUNT(*) AS events,
              SUM(CASE WHEN ${BLOCKED_SQL} THEN 1 ELSE 0 END) AS blocked,
              SUM(CASE WHEN ${ALLOWED_SQL} THEN 1 ELSE 0 END) AS allowed,
              MIN(time) AS firstSeen, MAX(time) AS lastSeen,
              COUNT(DISTINCT dst_port) AS distinctPorts
         FROM firewall_events
        WHERE (src_ip = @ip OR dst_ip = @ip) AND ${FW_ONLY_SQL}`,
    )
    .get({ ip }) as {
      events: number; blocked: number | null; allowed: number | null;
      firstSeen: number | null; lastSeen: number | null; distinctPorts: number | null;
    };

  const topPorts = db
    .prepare(
      `SELECT dst_port AS port, lower(coalesce(proto,'')) AS proto, COUNT(*) AS hits
         FROM firewall_events
        WHERE (src_ip = @ip OR dst_ip = @ip) AND ${FW_ONLY_SQL} AND dst_port IS NOT NULL
        GROUP BY dst_port, lower(coalesce(proto,''))
        ORDER BY hits DESC LIMIT 10`,
    )
    .all({ ip }) as { port: number; proto: string; hits: number }[];

  const recentEvents = db
    .prepare(
      `SELECT f.id, f.time, f.rule, f.action, f.event_type AS eventType,
              f.message_type AS messageType, f.src_ip AS srcIp, f.src_port AS srcPort,
              f.dst_ip AS dstIp, f.dst_port AS dstPort, f.proto,
              f.client_mac AS clientMac,
              (SELECT c.name FROM client_name_cache c WHERE c.mac = lower(f.client_mac)) AS clientName,
              f.reason
         FROM firewall_events f
        WHERE (f.src_ip = @ip OR f.dst_ip = @ip) AND ${FW_ONLY_SQL.replace(/rule/g, "f.rule").replace(/message_type/g, "f.message_type")}
        ORDER BY f.time DESC LIMIT 20`,
    )
    .all({ ip }) as IpDetail["recentEvents"];

  return {
    ip,
    known: matcher.matchIp(ip),
    geo: {
      country: row?.country ?? null,
      cc: row?.cc ?? null,
      city: row?.city ?? null,
      isp: row?.isp ?? null,
      asn: row?.asn ?? null,
      org: row?.org ?? null,
      ptr: row?.ptr ?? null,
      fetchedAt: row?.geo_fetched_at ?? null,
    },
    abuse: {
      score: row?.abuse_score ?? null,
      reports: row?.abuse_reports ?? null,
      fetchedAt: row?.abuse_fetched_at ?? null,
    },
    feedSources: feeds(ip) ?? [],
    stats: {
      events: stats.events ?? 0,
      blocked: stats.blocked ?? 0,
      allowed: stats.allowed ?? 0,
      firstSeen: stats.firstSeen ?? null,
      lastSeen: stats.lastSeen ?? null,
      distinctPorts: stats.distinctPorts ?? 0,
    },
    topPorts,
    recentEvents,
  };
}

// ---- Allowed traffic to risky external IPs --------------------------------

export type RiskyAllowedRow = {
  ip: string;
  hits: number;
  firstSeen: number;
  lastSeen: number;
  ports: number[];
  protos: string[];
  country: string | null;
  cc: string | null;
  org: string | null;
  asn: string | null;
  abuseScore: number | null;
  feedSources: string[];
};

export function riskyAllowed(
  db: Database.Database,
  opts: { since: number; until: number; feeds: FeedLookup; minScore?: number; limit?: number },
): { totalAllowEvents: number; rows: RiskyAllowedRow[] } {
  const minScore = opts.minScore ?? 40;
  const matcher = buildKnownMatcher(db);
  const totalAllowEvents = (
    db
      .prepare(
        `SELECT COUNT(*) AS n FROM firewall_events
          WHERE time >= @since AND time <= @until AND ${FW_ONLY_SQL}
            AND ${ALLOWED_SQL} AND dst_ip IS NOT NULL`,
      )
      .get({ since: opts.since, until: opts.until }) as { n: number }
  ).n;

  const grouped = db
    .prepare(
      `SELECT f.dst_ip AS ip,
              COUNT(*) AS hits,
              MIN(f.time) AS firstSeen,
              MAX(f.time) AS lastSeen,
              GROUP_CONCAT(DISTINCT f.dst_port) AS ports,
              GROUP_CONCAT(DISTINCT lower(coalesce(f.proto,''))) AS protos,
              MAX(ie.cc) AS cc, MAX(ie.country) AS country,
              MAX(ie.org) AS org, MAX(ie.asn) AS asn,
              MAX(ie.abuse_score) AS abuseScore
         FROM firewall_events f
         LEFT JOIN ip_enrichment ie ON ie.ip = f.dst_ip
        WHERE f.time >= @since AND f.time <= @until AND ${FW_ONLY_SQL.replace(/rule/g, "f.rule").replace(/message_type/g, "f.message_type")}
          AND ${ALLOWED_SQL.replace(/action/g, "f.action")} AND f.dst_ip IS NOT NULL
          AND f.src_ip IS NOT NULL AND ${PRIVATE_SRC_SQL.replace(/src_ip/g, "f.src_ip")}
        GROUP BY f.dst_ip
        ORDER BY hits DESC
        LIMIT 500`,
    )
    .all({ since: opts.since, until: opts.until }) as Array<{
      ip: string; hits: number; firstSeen: number; lastSeen: number;
      ports: string | null; protos: string | null; cc: string | null;
      country: string | null; org: string | null; asn: string | null;
      abuseScore: number | null;
    }>;

  const rows: RiskyAllowedRow[] = [];
  for (const r of grouped) {
    if (!r.ip || isPrivateIp(r.ip)) continue;
    if (matcher.matchIp(r.ip)) continue;
    const feedSources = opts.feeds(r.ip) ?? [];
    const score = r.abuseScore ?? null;
    if (!feedSources.length && !(score != null && score >= minScore)) continue;
    rows.push({
      ip: r.ip,
      hits: r.hits,
      firstSeen: r.firstSeen,
      lastSeen: r.lastSeen,
      ports: (r.ports ?? "").split(",").map((x) => Number(x)).filter((n) => Number.isFinite(n)),
      protos: (r.protos ?? "").split(",").filter(Boolean),
      country: r.country,
      cc: r.cc,
      org: r.org,
      asn: r.asn,
      abuseScore: score,
      feedSources,
    });
    if (rows.length >= (opts.limit ?? 50)) break;
  }
  return { totalAllowEvents, rows };
}

// ---- Threat map (country heat map) ----------------------------------------

export type MapCountry = {
  cc: string;
  country: string | null;
  blocked: number;
  allowed: number;
  total: number;
};

export function mapCountries(
  db: Database.Database,
  opts: { since: number; until: number },
): { countries: MapCountry[]; blockedTotal: number; allowedTotal: number } {
  const matcher = buildKnownMatcher(db);
  const byCc = new Map<string, MapCountry>();

  const blockedGroups = db
    .prepare(
      `SELECT ie.cc AS cc, ie.country AS country, f.src_ip AS ip, COUNT(*) AS hits
         FROM firewall_events f JOIN ip_enrichment ie ON ie.ip = f.src_ip
        WHERE f.time >= @since AND f.time <= @until AND ${FW_ONLY_SQL.replace(/rule/g, "f.rule").replace(/message_type/g, "f.message_type")}
          AND ${BLOCKED_SQL.replace(/action/g, "f.action")} AND f.src_ip IS NOT NULL
        GROUP BY f.src_ip`,
    )
    .all({ since: opts.since, until: opts.until }) as Array<{ cc: string | null; country: string | null; ip: string; hits: number }>;

  const allowedGroups = db
    .prepare(
      `SELECT ie.cc AS cc, ie.country AS country, f.dst_ip AS ip, COUNT(*) AS hits
         FROM firewall_events f JOIN ip_enrichment ie ON ie.ip = f.dst_ip
        WHERE f.time >= @since AND f.time <= @until AND ${FW_ONLY_SQL.replace(/rule/g, "f.rule").replace(/message_type/g, "f.message_type")}
          AND ${ALLOWED_SQL.replace(/action/g, "f.action")} AND f.dst_ip IS NOT NULL
          AND f.src_ip IS NOT NULL AND ${PRIVATE_SRC_SQL.replace(/src_ip/g, "f.src_ip")}
        GROUP BY f.dst_ip`,
    )
    .all({ since: opts.since, until: opts.until }) as Array<{ cc: string | null; country: string | null; ip: string; hits: number }>;

  let blockedTotal = 0;
  let allowedTotal = 0;
  const add = (cc: string | null, country: string | null, kind: "blocked" | "allowed", hits: number) => {
    if (!cc) return;
    const key = cc.toUpperCase();
    const e = byCc.get(key) ?? { cc: key, country, blocked: 0, allowed: 0, total: 0 };
    if (country && !e.country) e.country = country;
    e[kind] += hits;
    e.total += hits;
    byCc.set(key, e);
    if (kind === "blocked") blockedTotal += hits;
    else allowedTotal += hits;
  };

  for (const g of blockedGroups) {
    if (matcher.matchIp(g.ip)) continue;
    add(g.cc, g.country, "blocked", g.hits);
  }
  for (const g of allowedGroups) {
    if (matcher.matchIp(g.ip)) continue;
    add(g.cc, g.country, "allowed", g.hits);
  }
  const countries = [...byCc.values()].sort((a, b) => b.total - a.total || b.blocked - a.blocked);
  return { countries, blockedTotal, allowedTotal };
}

// ---- New-device radar -----------------------------------------------------

export type NewDeviceRow = {
  mac: string;
  name: string | null;
  hostname: string | null;
  ip: string | null;
  vendor: string | null;
  firstSeen: number;
  lastSeen: number;
  events: number;
};

export function newDevices(
  db: Database.Database,
  opts: { since: number; vendor: (mac: string) => string | null },
): NewDeviceRow[] {
  const matcher = buildKnownMatcher(db);
  const rows = db
    .prepare(
      `WITH macs AS (
         SELECT lower(mac) AS mac, time FROM dhcp_leases WHERE mac IS NOT NULL
         UNION ALL
         SELECT lower(client_mac), time FROM internal_events WHERE client_mac IS NOT NULL
         UNION ALL
         SELECT lower(mac), time FROM wifi_auth_events WHERE mac IS NOT NULL
         UNION ALL
         SELECT lower(client_mac), time FROM firewall_events WHERE client_mac IS NOT NULL
         UNION ALL
         SELECT lower(mac), time FROM client_ip_history WHERE mac IS NOT NULL
       )
       SELECT mac, MIN(time) AS firstSeen, MAX(time) AS lastSeen, COUNT(*) AS events
         FROM macs
        GROUP BY mac
       HAVING MIN(time) >= @since
        ORDER BY firstSeen DESC
        LIMIT 200`,
    )
    .all({ since: opts.since }) as Array<{ mac: string; firstSeen: number; lastSeen: number; events: number }>;

  const nameCache = new Map<string, string>();
  try {
    for (const r of db.prepare("SELECT mac, name FROM client_name_cache").all() as Array<{ mac: string; name: string }>) {
      nameCache.set(String(r.mac).toLowerCase(), r.name);
    }
  } catch { /* older db */ }

  const dhcp = new Map<string, { ip: string; hostname: string | null }>();
  for (const r of db
    .prepare(
      `SELECT d.mac AS mac, d.ip AS ip, d.hostname AS hostname
         FROM dhcp_leases d
         JOIN (SELECT mac, MAX(time) AS t FROM dhcp_leases GROUP BY mac) m
           ON m.mac = d.mac AND m.t = d.time
        GROUP BY d.mac`,
    )
    .all() as Array<{ mac: string; ip: string; hostname: string | null }>) {
    dhcp.set(String(r.mac).toLowerCase(), { ip: r.ip, hostname: r.hostname });
  }

  const internal = new Map<string, { name: string | null; ip: string | null }>();
  for (const r of db
    .prepare(
      `SELECT i.client_mac AS mac, i.client_name AS name, i.client_ip AS ip
         FROM internal_events i
         JOIN (SELECT client_mac, MAX(time) AS t FROM internal_events WHERE client_mac IS NOT NULL GROUP BY client_mac) m
           ON m.client_mac = i.client_mac AND m.t = i.time
        GROUP BY i.client_mac`,
    )
    .all() as Array<{ mac: string; name: string | null; ip: string | null }>) {
    internal.set(String(r.mac).toLowerCase(), { name: r.name, ip: r.ip });
  }

  const hist = new Map<string, string>();
  for (const r of db
    .prepare(
      `SELECT h.mac AS mac, h.ip AS ip
         FROM client_ip_history h
         JOIN (SELECT mac, MAX(time) AS t FROM client_ip_history GROUP BY mac) m
           ON m.mac = h.mac AND m.t = h.time
        GROUP BY h.mac`,
    )
    .all() as Array<{ mac: string; ip: string }>) {
    hist.set(String(r.mac).toLowerCase(), r.ip);
  }

  const out: NewDeviceRow[] = [];
  for (const r of rows) {
    if (matcher.matchMac(r.mac)) continue;
    const d = dhcp.get(r.mac);
    const i = internal.get(r.mac);
    out.push({
      mac: r.mac,
      name: nameCache.get(r.mac) ?? d?.hostname ?? i?.name ?? null,
      hostname: d?.hostname ?? null,
      ip: d?.ip ?? i?.ip ?? hist.get(r.mac) ?? null,
      vendor: opts.vendor(r.mac),
      firstSeen: r.firstSeen,
      lastSeen: r.lastSeen,
      events: r.events,
    });
  }
  return out;
}

// ---- Config-change timeline ----------------------------------------------

export type ConfigChangeRow = {
  id: number;
  time: number;
  actor: string | null;
  eventType: string;
  reason: string | null;
  source: string;
};

export function configChanges(
  db: Database.Database,
  opts: { since?: number; until?: number; limit?: number; q?: string },
): ConfigChangeRow[] {
  const limit = Math.min(500, Math.max(1, opts.limit ?? 200));
  const clauses = ["event_type LIKE 'config%'"];
  const params: Record<string, unknown> = { limit };
  if (opts.since != null) { clauses.push("time >= @since"); params.since = opts.since; }
  if (opts.until != null) { clauses.push("time <= @until"); params.until = opts.until; }
  const q = opts.q?.trim();
  if (q) {
    clauses.push("(coalesce(reason,'') LIKE @q OR coalesce(client_name,'') LIKE @q)");
    params.q = `%${q}%`;
  }
  const rows = db
    .prepare(
      `SELECT id, time, client_name AS actor, event_type AS eventType, reason, source
         FROM internal_events
        WHERE ${clauses.join(" AND ")}
        ORDER BY time DESC LIMIT @limit`,
    )
    .all(params) as ConfigChangeRow[];
  return rows;
}
