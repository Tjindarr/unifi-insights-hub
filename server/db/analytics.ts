// Firewall log analytics over the retention window.
//
// All queries exclude the legacy STA-TRACKER association rows that share the
// firewall_events table (they are Wi-Fi events handled by the Internal view).
// Private/LAN addresses are filtered out in JS so RFC1918/CGNAT/link-local
// heuristics stay identical to the rest of the app. Known/trusted targets are
// excluded from source lists and counts.

import type Database from "better-sqlite3";

import { isPrivateIp } from "../export/firewall-log.ts";
import { buildKnownMatcher } from "./known.ts";

const BLOCKED_SQL = `lower(coalesce(action,'')) IN ('block','deny','drop','reject','failure')`;
const FW_ONLY_SQL = `(message_type IS NULL OR message_type NOT GLOB 'STA_*')
  AND (rule IS NULL OR rule <> 'STA-TRACKER')`;

export type ExternalSourceRow = {
  ip: string;
  hits: number;
  blocked: number;
  distinctPorts: number;
  distinctDays: number;
  firstSeen: number;
  lastSeen: number;
  cc?: string | null;
  country?: string | null;
  abuseScore?: number | null;
  feedSources?: string[];
};

export type AnalyticsNewSource = {
  ip: string;
  hits: number;
  firstSeen: number;
  lastSeen: number;
  cc?: string | null;
  country?: string | null;
  abuseScore?: number | null;
  feedSources?: string[];
};

export type AnalyticsCountry = {
  cc: string;
  country: string | null;
  hits: number;
};

export type AnalyticsResult = {
  window: { since: number; until: number };
  totals: {
    events: number;
    blocked: number;
    externalSources: number;
    newSources: number;
    distinctPorts: number;
  };
  previous: { events: number; blocked: number; since: number; until: number };
  topTalkers: ExternalSourceRow[];
  repeatOffenders: ExternalSourceRow[];
  topPorts: { port: number; proto: string; hits: number; prevHits: number; distinctSources: number }[];
  topRules: { rule: string; action: string; hits: number; lastSeen: number }[];
  newSources: AnalyticsNewSource[];
  newCountries: AnalyticsCountry[];
};

export function analytics(
  db: Database.Database,
  opts: { since?: number; until?: number; newWithinMs?: number },
): AnalyticsResult {
  const now = Date.now();
  const until = opts.until != null ? opts.until : now;
  const since = opts.since != null ? opts.since : until - 24 * 60 * 60_000;
  const newCutoff = until - (opts.newWithinMs ?? 24 * 60 * 60_000);
  const timeWhere = "time >= @since AND time <= @until";
  const windowParams = { since, until };
  const matcher = buildKnownMatcher(db);
  const span = Math.max(1, until - since);
  const prevSince = since - span;
  const prevUntil = since;

  const totalsFor = (p: { since: number; until: number }) =>
    db
      .prepare(`
        SELECT COUNT(*) AS events,
               SUM(CASE WHEN ${BLOCKED_SQL} THEN 1 ELSE 0 END) AS blocked,
               COUNT(DISTINCT CASE WHEN dst_port IS NOT NULL THEN dst_port || '/' || lower(coalesce(proto,'')) END) AS distinctPorts
          FROM firewall_events
         WHERE ${FW_ONLY_SQL} AND ${timeWhere}
      `)
      .get(p) as { events: number; blocked: number | null; distinctPorts: number | null };

  const totalsRow = totalsFor(windowParams);
  const prevTotalsRow = totalsFor({ since: prevSince, until: prevUntil });

  // All external sources active in the window (counts + behaviour).
  const sourceRows = db
    .prepare(`
      SELECT src_ip AS ip,
             COUNT(*) AS hits,
             SUM(CASE WHEN ${BLOCKED_SQL} THEN 1 ELSE 0 END) AS blocked,
             COUNT(DISTINCT dst_port) AS distinctPorts,
             COUNT(DISTINCT date(time / 1000, 'unixepoch')) AS distinctDays,
             MIN(time) AS firstSeen,
             MAX(time) AS lastSeen
        FROM firewall_events
       WHERE ${FW_ONLY_SQL} AND ${timeWhere} AND src_ip IS NOT NULL AND src_ip NOT GLOB '*:*'
       GROUP BY src_ip
       ORDER BY hits DESC
    `)
    .all(windowParams) as ExternalSourceRow[];
  const external = sourceRows.filter((r) => !isPrivateIp(r.ip) && !matcher.matchIp(r.ip));

  const topTalkers = external.slice(0, 20);

  const repeatOffenders = external
    .filter((r) => r.distinctPorts >= 2 || r.hits >= 5)
    .sort((a, b) => b.distinctPorts - a.distinctPorts || b.hits - a.hits)
    .slice(0, 20);

  const topPorts = db
    .prepare(`
      SELECT dst_port AS port,
             lower(coalesce(proto,'')) AS proto,
             COUNT(*) AS hits,
             COUNT(DISTINCT src_ip) AS distinctSources
        FROM firewall_events
       WHERE ${FW_ONLY_SQL} AND ${timeWhere} AND dst_port IS NOT NULL
       GROUP BY dst_port, lower(coalesce(proto,''))
       ORDER BY hits DESC
       LIMIT 20
    `)
    .all(windowParams) as { port: number; proto: string; hits: number; distinctSources: number }[];

  const prevPortRows = db
    .prepare(`
      SELECT dst_port AS port, lower(coalesce(proto,'')) AS proto, COUNT(*) AS hits
        FROM firewall_events
       WHERE ${FW_ONLY_SQL} AND ${timeWhere} AND dst_port IS NOT NULL
       GROUP BY dst_port, lower(coalesce(proto,''))
    `)
    .all({ since: prevSince, until: prevUntil }) as { port: number; proto: string; hits: number }[];
  const prevPortMap = new Map(prevPortRows.map((p) => [`${p.port}/${p.proto}`, p.hits]));

  const topRules = db
    .prepare(`
      SELECT coalesce(rule,'(unknown)') AS rule,
             lower(coalesce(action,'')) AS action,
             COUNT(*) AS hits,
             MAX(time) AS lastSeen
        FROM firewall_events
       WHERE ${FW_ONLY_SQL} AND ${timeWhere}
       GROUP BY coalesce(rule,'(unknown)'), lower(coalesce(action,''))
       ORDER BY hits DESC
       LIMIT 20
    `)
    .all(windowParams) as { rule: string; action: string; hits: number; lastSeen: number }[];

  // External sources whose first ever appearance is inside the new window —
  // computed against the whole table, not just the selected range.
  const newRows = db
    .prepare(`
      SELECT src_ip AS ip,
             COUNT(*) AS hits,
             MIN(time) AS firstSeen,
             MAX(time) AS lastSeen
        FROM firewall_events
       WHERE ${FW_ONLY_SQL} AND src_ip IS NOT NULL AND src_ip NOT GLOB '*:*'
       GROUP BY src_ip
      HAVING MIN(time) >= @newCutoff
       ORDER BY firstSeen DESC
       LIMIT 200
    `)
    .all({ newCutoff }) as { ip: string; hits: number; firstSeen: number; lastSeen: number }[];
  const newSources = newRows.filter(
    (r) => !isPrivateIp(r.ip) && !matcher.matchIp(r.ip),
  ) as AnalyticsNewSource[];

  // Week-over-week countries: blocked-source geography for the current and
  // previous period; countries only present now are "new countries".
  const countriesFor = (p: { since: number; until: number }) => {
    const rows = db
      .prepare(`
        SELECT ie.cc AS cc, ie.country AS country, f.src_ip AS ip, COUNT(*) AS hits
          FROM firewall_events f JOIN ip_enrichment ie ON ie.ip = f.src_ip
         WHERE f.time >= @since AND f.time <= @until
           AND ${FW_ONLY_SQL.replace(/rule/g, "f.rule").replace(/message_type/g, "f.message_type")}
           AND f.src_ip IS NOT NULL
         GROUP BY f.src_ip
      `)
      .all(p) as Array<{ cc: string | null; country: string | null; ip: string; hits: number }>;
    const map = new Map<string, AnalyticsCountry>();
    for (const r of rows) {
      if (!r.cc || matcher.matchIp(r.ip) || isPrivateIp(r.ip)) continue;
      const cc = r.cc.toUpperCase();
      const cur = map.get(cc) ?? { cc, country: r.country, hits: 0 };
      cur.hits += r.hits;
      if (r.country && !cur.country) cur.country = r.country;
      map.set(cc, cur);
    }
    return map;
  };
  const curCountries = countriesFor(windowParams);
  const prevCountries = countriesFor({ since: prevSince, until: prevUntil });
  const newCountries = [...curCountries.values()]
    .filter((c) => !prevCountries.has(c.cc))
    .sort((a, b) => b.hits - a.hits)
    .slice(0, 12);

  return {
    window: { since, until },
    totals: {
      events: totalsRow.events ?? 0,
      blocked: totalsRow.blocked ?? 0,
      externalSources: external.length,
      newSources: newSources.length,
      distinctPorts: totalsRow.distinctPorts ?? 0,
    },
    previous: {
      events: prevTotalsRow.events ?? 0,
      blocked: prevTotalsRow.blocked ?? 0,
      since: prevSince,
      until: prevUntil,
    },
    topTalkers,
    repeatOffenders,
    topPorts: topPorts.map((p) => ({
      ...p,
      prevHits: prevPortMap.get(`${p.port}/${p.proto}`) ?? 0,
    })),
    topRules,
    newSources: newSources.slice(0, 20),
    newCountries,
  };
}
