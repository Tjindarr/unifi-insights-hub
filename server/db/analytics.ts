// Firewall log analytics over the retention window.
//
// All queries exclude the legacy STA-TRACKER association rows that share the
// firewall_events table (they are Wi-Fi events handled by the Internal view).
// Private/LAN addresses are filtered out in JS so RFC1918/CGNAT/link-local
// heuristics stay identical to the rest of the app.

import type Database from "better-sqlite3";

import { isPrivateIp } from "../export/firewall-log.ts";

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

export type AnalyticsResult = {
  window: { since: number; until: number };
  totals: {
    events: number;
    blocked: number;
    externalSources: number;
    newSources: number;
    distinctPorts: number;
  };
  topTalkers: ExternalSourceRow[];
  repeatOffenders: ExternalSourceRow[];
  topPorts: { port: number; proto: string; hits: number; distinctSources: number }[];
  topRules: { rule: string; action: string; hits: number; lastSeen: number }[];
  newSources: AnalyticsNewSource[];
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

  const totalsRow = db
    .prepare(`
      SELECT COUNT(*) AS events,
             SUM(CASE WHEN ${BLOCKED_SQL} THEN 1 ELSE 0 END) AS blocked,
             COUNT(DISTINCT CASE WHEN dst_port IS NOT NULL THEN dst_port || '/' || lower(coalesce(proto,'')) END) AS distinctPorts
        FROM firewall_events
       WHERE ${FW_ONLY_SQL} AND ${timeWhere}
    `)
    .get(windowParams) as { events: number; blocked: number | null; distinctPorts: number | null };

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
  const external = sourceRows.filter((r) => !isPrivateIp(r.ip));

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
  const newSources = newRows.filter((r) => !isPrivateIp(r.ip)) as AnalyticsNewSource[];

  return {
    window: { since, until },
    totals: {
      events: totalsRow.events ?? 0,
      blocked: totalsRow.blocked ?? 0,
      externalSources: external.length,
      newSources: newSources.length,
      distinctPorts: totalsRow.distinctPorts ?? 0,
    },
    topTalkers,
    repeatOffenders,
    topPorts,
    topRules,
    newSources: newSources.slice(0, 20),
  };
}
