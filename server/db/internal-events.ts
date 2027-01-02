// Internal (non-firewall) events: Wi-Fi client lifecycle, admin audit, DHCP.
//
// Merges three sources so the Internal view and its chart show real activity:
//   - internal_events  (CEF client/audit + AP hostapd client lifecycle)
//   - wifi_auth_events (STA-TRACKER association/auth/roam blobs)
//   - dhcp_leases      (dnsmasq DHCPREQUEST/ACK/... from the gateway)

import type Database from "better-sqlite3";

export type InternalEventCategory =
  | "connect"
  | "disconnect"
  | "auth-success"
  | "auth-failure"
  | "roam"
  | "other";

export type InternalEventRow = {
  id: string;
  time: number;
  host: string | null;
  source: string;
  category: InternalEventCategory;
  event_type: string;
  outcome: string | null;
  client_mac: string | null;
  client_ip: string | null;
  client_name: string | null;
  vap: string | null;
  rssi: number | null;
  reason: string | null;
  raw_json: string | null;
};

export type InternalBucketRow = {
  t: number;
  connect: number;
  disconnect: number;
  authSuccess: number;
  authFailure: number;
  roam: number;
  other: number;
};

/**
 * Category for an internal event. Mirrors `internalCategory` on the frontend
 * and `internalCategorySql()` below — keep all three in sync.
 */
export function categoriseInternal(
  eventType: string | null | undefined,
  outcome: string | null | undefined,
): InternalEventCategory {
  const t = (eventType ?? "").toLowerCase();
  if (outcome === "failure" || /fail|mismatch/.test(t)) return "auth-failure";
  if (["success", "sta_auth_success", "sta_authenticated", "authenticated", "auth_success"].includes(t)) {
    return "auth-success";
  }
  if (t.includes("roam")) return "roam";
  if (/leave|disconnect|disassoc|deauth/.test(t)) return "disconnect";
  if (/assoc|connect/.test(t)) return "connect";
  return "other";
}

function internalCategorySql(): string {
  return `CASE
    WHEN lower(coalesce(outcome,'')) = 'failure'
      OR lower(coalesce(event_type,'')) LIKE '%fail%'
      OR lower(coalesce(event_type,'')) LIKE '%mismatch%' THEN 'auth-failure'
    WHEN lower(coalesce(event_type,'')) IN ('success','sta_auth_success','sta_authenticated','authenticated','auth_success') THEN 'auth-success'
    WHEN lower(coalesce(event_type,'')) LIKE '%roam%' THEN 'roam'
    WHEN lower(coalesce(event_type,'')) LIKE '%leave%'
      OR lower(coalesce(event_type,'')) LIKE '%disconnect%'
      OR lower(coalesce(event_type,'')) LIKE '%disassoc%'
      OR lower(coalesce(event_type,'')) LIKE '%deauth%' THEN 'disconnect'
    WHEN lower(coalesce(event_type,'')) LIKE '%assoc%'
      OR lower(coalesce(event_type,'')) LIKE '%connect%' THEN 'connect'
    ELSE 'other'
  END`;
}

// One row shape for every internal-event source. STA-TRACKER and DHCP rows
// stay in their own tables (history + per-client details use them).
const INTERNAL_EVENTS_CTE = `
  WITH merged AS (
    SELECT 'ie' || ie.id AS id, ie.time AS time, ie.host AS host, ie.source AS source,
           ie.event_type AS event_type, ie.outcome AS outcome,
           ie.client_mac AS client_mac, ie.client_ip AS client_ip,
           COALESCE(ie.client_name, c.name) AS client_name,
           ie.vap AS vap, ie.rssi AS rssi, ie.reason AS reason, ie.raw_json AS raw_json
      FROM internal_events ie
      LEFT JOIN client_name_cache c ON c.mac = ie.client_mac
    UNION ALL
    SELECT 'sta' || w.id, w.time, NULL, 'sta-tracker', COALESCE(w.event_type,''),
           CASE WHEN w.event_type = 'failure' THEN 'failure' ELSE 'success' END,
           w.mac, NULL, c.name, w.vap, w.rssi, w.reason, NULL
      FROM wifi_auth_events w
      LEFT JOIN client_name_cache c ON c.mac = w.mac
    UNION ALL
    SELECT 'dhcp' || d.id, d.time, NULL, 'dhcp',
           'dhcp_' || replace(lower(d.op), 'dhcp', ''), 'info',
           d.mac, d.ip, COALESCE(d.hostname, c.name), NULL, NULL, NULL, NULL
      FROM dhcp_leases d
      LEFT JOIN client_name_cache c ON c.mac = d.mac
  )`;

export function internalEvents(
  db: Database.Database,
  opts: { since?: number; until?: number; limit?: number; category?: string; q?: string },
): InternalEventRow[] {
  const limit = Math.min(Math.max(1, Math.floor(Number(opts.limit) || 500)), 20000);
  const where: string[] = [];
  const params: Record<string, unknown> = { limit };
  if (opts.since != null) {
    where.push("time >= @since");
    params.since = opts.since;
  }
  if (opts.until != null) {
    where.push("time <= @until");
    params.until = opts.until;
  }
  const catSql = internalCategorySql();
  if (opts.category) {
    where.push(`${catSql} = @category`);
    params.category = opts.category;
  }
  if (opts.q?.trim()) {
    where.push(`(
      instr(lower(coalesce(client_mac,'')),  lower(@q)) > 0
      OR instr(lower(coalesce(client_name,'')), lower(@q)) > 0
      OR instr(lower(coalesce(client_ip,'')),   lower(@q)) > 0
      OR instr(lower(coalesce(vap,'')),         lower(@q)) > 0
      OR instr(lower(coalesce(reason,'')),      lower(@q)) > 0
      OR instr(lower(coalesce(event_type,'')),  lower(@q)) > 0
      OR instr(lower(coalesce(source,'')),      lower(@q)) > 0
    )`);
    params.q = opts.q.trim();
  }
  const sql = `${INTERNAL_EVENTS_CTE}
    SELECT *, ${catSql} AS category
      FROM merged
     ${where.length ? "WHERE " + where.join(" AND ") : ""}
     ORDER BY time DESC
     LIMIT @limit`;
  return db.prepare(sql).all(params) as InternalEventRow[];
}

/**
 * Internal events bucketed by category for the active time range. Driven only
 * by the global time range, never by the table's "Last N" limit.
 */
export function internalEventBuckets(
  db: Database.Database,
  opts: { since?: number; until?: number; rangeMs?: number; bucketMs: number },
): InternalBucketRow[] {
  const params: Record<string, unknown> = { bucket: opts.bucketMs };
  const newest = (db.prepare(`${INTERNAL_EVENTS_CTE} SELECT MAX(time) AS newest FROM merged`).get() as {
    newest: number | null;
  }).newest;
  if (newest == null) return [];

  const now = Date.now();
  let timeFilter: string;
  if (opts.since != null && opts.until != null && opts.until > opts.since) {
    params.since = Math.floor(opts.since / opts.bucketMs) * opts.bucketMs;
    params.until = opts.until;
    timeFilter = "AND time >= @since AND time <= @until";
  } else {
    const rangeMs = opts.rangeMs ?? 60 * 60_000;
    const end = Math.max(now, newest);
    params.since = Math.floor((end - rangeMs) / opts.bucketMs) * opts.bucketMs;
    timeFilter = "AND time >= @since";
  }

  const catSql = internalCategorySql();
  return db.prepare(`
    ${INTERNAL_EVENTS_CTE},
    categorised AS (
      SELECT time, ${catSql} AS category
        FROM merged
       WHERE 1=1
        ${timeFilter}
    )
    SELECT
      (time / CAST(@bucket AS INTEGER)) * CAST(@bucket AS INTEGER) AS t,
      SUM(CASE WHEN category = 'connect' THEN 1 ELSE 0 END) AS connect,
      SUM(CASE WHEN category = 'disconnect' THEN 1 ELSE 0 END) AS disconnect,
      SUM(CASE WHEN category = 'auth-success' THEN 1 ELSE 0 END) AS authSuccess,
      SUM(CASE WHEN category = 'auth-failure' THEN 1 ELSE 0 END) AS authFailure,
      SUM(CASE WHEN category = 'roam' THEN 1 ELSE 0 END) AS roam,
      SUM(CASE WHEN category = 'other' THEN 1 ELSE 0 END) AS other
    FROM categorised
    GROUP BY t
    ORDER BY t ASC
  `).all(params) as InternalBucketRow[];
}
