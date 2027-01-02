// JSON Lines export of enriched firewall events.
//
// Tails the `firewall_events` table by id and appends one JSON object per line
// to <dir>/<fileName>, rotating by size and keeping a bounded number of files.
// Enrichment is server-side and uses only locally cached data:
//   - local threat-feed matches (threat_feed_ip / threat_feed_cidr)
//   - cached AbuseIPDB confidence from ip_enrichment
// No external API calls are made, so the free-tier quota is never spent here.
//
// Passive by design: this module only reads the DB and writes a log file.

import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { basename, join } from "node:path";
import type Database from "better-sqlite3";

import type { LogExportSettings } from "../config.ts";

export type Direction = "inbound" | "outbound" | "internal" | "unknown";
export type ThreatLevel = "unknown" | "clean" | "low" | "medium" | "high";

export type ThreatAssessment = {
  level: ThreatLevel;
  /** 0..100. 100 for any blocklist feed hit, else cached AbuseIPDB confidence. null = no data. */
  score: number | null;
  /** The public IP the assessment applies to, if the event has one. */
  external_ip: string | null;
  /** Cached AbuseIPDB confidence score (never faked from a feed match). */
  abuseipdb_confidence: number | null;
  abuseipdb_reports: number | null;
  /** Threat-intel sources that flagged the IP (feed ids, plus "abuseipdb"). */
  sources: string[];
  feed_sources: string[];
};

export type ExportedFirewallEvent = {
  schema: "firesight.firewall-event.v1";
  kind: "iptables" | "cef";
  event_id: number;
  ts: number;
  time: string;
  /** Number of identical per-packet rows collapsed into this line (1 when unique or collapsing is off). */
  count: number;
  action: string | null;
  direction: Direction;
  rule: string | null;
  rule_tag: string | null;
  src_ip: string | null;
  src_port: number | null;
  dst_ip: string | null;
  dst_port: number | null;
  proto: string | null;
  src_zone: string | null;
  dst_zone: string | null;
  src_interface: string | null;
  dst_interface: string | null;
  client_mac: string | null;
  client_name: string | null;
  event_type: string | null;
  message_type: string | null;
  reason: string | null;
  threat: ThreatAssessment;
};

export type FirewallEventRow = {
  id: number;
  time: number;
  rule: string | null;
  action: string | null;
  event_type: string | null;
  message_type: string | null;
  client_mac: string | null;
  src_ip: string | null;
  src_port: number | null;
  dst_ip: string | null;
  dst_port: number | null;
  proto: string | null;
  vap: string | null;
  rssi: number | null;
  reason: string | null;
  raw_json: string | null;
};

// ---- IP helpers ----------------------------------------------------------

/** RFC1918 / loopback / link-local / multicast / CGNAT / documentation. */
export function isPrivateIp(ip?: string | null): boolean {
  if (!ip) return true;
  const v = ip.trim();
  if (!v) return true;
  if (v.includes(":")) {
    const lower = v.toLowerCase();
    return (
      lower === "::" ||
      lower === "::1" ||
      lower.startsWith("fe80") ||
      lower.startsWith("fc") ||
      lower.startsWith("fd") ||
      lower.startsWith("ff")
    );
  }
  return /^(0\.|10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|22[4-9]\.|2[3-5]\d\.|255\.255\.255\.255)/.test(v);
}

export function externalIpOf(e: { src_ip?: string | null; dst_ip?: string | null }): string | null {
  if (e.src_ip && !isPrivateIp(e.src_ip)) return e.src_ip;
  if (e.dst_ip && !isPrivateIp(e.dst_ip)) return e.dst_ip;
  return null;
}

// ---- Threat assessment ---------------------------------------------------

/** Tier derived from a 0..100 threat score (mirrors the frontend thresholds). */
export function threatLevelFor(score: number | null): ThreatLevel {
  if (score == null) return "unknown";
  if (score >= 75) return "high";
  if (score >= 40) return "medium";
  if (score >= 10) return "low";
  return "clean";
}

/**
 * Combine local blocklist hits and the cached AbuseIPDB confidence into a
 * single assessment. A feed hit reports score 100 (it is a blocklist match)
 * but the AbuseIPDB confidence is kept as its real value, so consumers can
 * tell the two apart instead of seeing a fabricated 100% confidence.
 */
export function assessThreat(args: {
  externalIp: string | null;
  feedSources: string[] | null;
  abuseScore: number | null | undefined;
  abuseReports: number | null | undefined;
}): ThreatAssessment {
  const feedSources = Array.from(new Set(args.feedSources ?? []));
  const abuseScore = args.abuseScore == null ? null : Number(args.abuseScore);
  const abuseReports = args.abuseReports == null ? null : Number(args.abuseReports);

  let score: number | null = null;
  if (feedSources.length) score = 100;
  else if (abuseScore != null && Number.isFinite(abuseScore)) score = abuseScore;

  const sources: string[] = [];
  if (abuseScore != null) sources.push("abuseipdb");
  for (const s of feedSources) sources.push(s);

  return {
    level: threatLevelFor(score),
    score,
    external_ip: args.externalIp,
    abuseipdb_confidence: abuseScore != null && Number.isFinite(abuseScore) ? abuseScore : null,
    abuseipdb_reports: abuseReports,
    sources,
    feed_sources: feedSources,
  };
}

// ---- Direction / zone derivation ----------------------------------------

type RawFields = {
  srcZone?: string | null;
  dstZone?: string | null;
  descr?: string | null;
  in?: string | null;
  out?: string | null;
  signature?: string | null;
};

function parseRaw(rawJson: string | null): RawFields {
  if (!rawJson) return {};
  try {
    const v = JSON.parse(rawJson) as Record<string, unknown>;
    const str = (x: unknown) => (typeof x === "string" && x.trim() ? x.trim() : null);
    return {
      srcZone: str(v.srcZone),
      dstZone: str(v.dstZone),
      descr: str(v.descr),
      in: str(v.in),
      out: str(v.out),
      signature: str(v.signature),
    };
  } catch {
    return {};
  }
}

/** Extract the iptables chain tag (e.g. WAN_LOCAL) from the parsed row. */
export function chainFromRow(rule: string | null, raw: RawFields): string | null {
  const descr = raw.descr?.match(/^\[([A-Za-z0-9_]+)\]/)?.[1];
  if (descr) return descr.toUpperCase();
  const fromRule = rule?.match(/^([A-Z][A-Z0-9_]*_\d+)(?:-\d+)?/)?.[1];
  if (fromRule) return fromRule.toUpperCase();
  return null;
}

const EXTERNAL_ZONE_RE = /^(wan|external|internet|untrust|outside)$/i;

export function classifyChain(chain: string | null): {
  srcZone: string | null;
  dstZone: string | null;
  direction: Direction;
} | null {
  if (!chain) return null;
  const upper = chain.toUpperCase();
  // WANv6_LOCAL / WAN6_LOCAL -> normalize trailing v6/6 in the head segment.
  const parts = upper.split("_");
  const head = parts[0].replace(/V?6$/, "");
  const suffix = parts.slice(1).join("_") || "UNKNOWN";

  if (head === "WAN") {
    if (suffix === "LOCAL") return { srcZone: "wan", dstZone: "router", direction: "inbound" };
    if (suffix === "IN") return { srcZone: "wan", dstZone: "lan", direction: "inbound" };
    if (suffix === "OUT") return { srcZone: "wan", dstZone: "wan", direction: "unknown" };
    return { srcZone: "wan", dstZone: null, direction: "inbound" };
  }
  if (head === "LAN") {
    if (suffix === "OUT" || suffix === "WAN") return { srcZone: "lan", dstZone: "wan", direction: "outbound" };
    if (suffix === "LOCAL") return { srcZone: "lan", dstZone: "router", direction: "internal" };
    if (suffix === "IN") return { srcZone: "lan", dstZone: "lan", direction: "internal" };
    return { srcZone: "lan", dstZone: null, direction: "internal" };
  }
  if (head === "GUEST") {
    if (suffix === "OUT" || suffix === "WAN") return { srcZone: "guest", dstZone: "wan", direction: "outbound" };
    if (suffix === "LOCAL") return { srcZone: "guest", dstZone: "router", direction: "internal" };
    if (suffix === "IN") return { srcZone: "guest", dstZone: "lan", direction: "internal" };
    return { srcZone: "guest", dstZone: null, direction: "unknown" };
  }
  return null;
}

function directionFromZones(
  srcZone: string | null,
  dstZone: string | null,
): Direction | null {
  if (!srcZone && !dstZone) return null;
  const srcExt = srcZone ? EXTERNAL_ZONE_RE.test(srcZone) : null;
  const dstExt = dstZone ? EXTERNAL_ZONE_RE.test(dstZone) : null;
  if (srcExt === true && dstExt !== true) return "inbound";
  if (dstExt === true && srcExt !== true) return "outbound";
  if (srcExt === false && dstExt === false) return "internal";
  return null;
}

function directionFromIps(srcIp: string | null, dstIp: string | null): Direction {
  if (!srcIp && !dstIp) return "unknown";
  const srcExt = srcIp ? !isPrivateIp(srcIp) : null;
  const dstExt = dstIp ? !isPrivateIp(dstIp) : null;
  if (srcExt === true && dstExt === false) return "inbound";
  if (srcExt === false && dstExt === true) return "outbound";
  if (srcExt === false && dstExt === false) return "internal";
  return "unknown";
}

export function deriveDirection(row: FirewallEventRow, raw: RawFields, chain: string | null): Direction {
  // 1. UniFi Network 10.x CEF zone-based firewall events carry explicit zones.
  if (raw.srcZone || raw.dstZone) {
    const d = directionFromZones(raw.srcZone ?? null, raw.dstZone ?? null);
    if (d) return d;
  }
  // 2. Legacy iptables-style chain tag (WAN_IN, LAN_OUT, ...).
  const byChain = classifyChain(chain);
  if (byChain) return byChain.direction;
  // 3. Fall back to private-vs-public address heuristics.
  return directionFromIps(row.src_ip, row.dst_ip);
}

export function deriveZones(row: FirewallEventRow, raw: RawFields, chain: string | null): {
  srcZone: string | null;
  dstZone: string | null;
} {
  if (raw.srcZone || raw.dstZone) {
    return { srcZone: raw.srcZone ?? null, dstZone: raw.dstZone ?? null };
  }
  const byChain = classifyChain(chain);
  if (byChain) return { srcZone: byChain.srcZone, dstZone: byChain.dstZone };
  return { srcZone: null, dstZone: null };
}

export function ruleTagOf(row: FirewallEventRow, raw: RawFields, chain: string | null): string | null {
  const m = row.rule?.match(/^([A-Z][A-Z0-9_]+-\d+)/);
  if (m) return m[1];
  if (chain) return chain;
  return null;
}

// ---- Record building -----------------------------------------------------

export type ThreatLookup = {
  /** Feed ids that flag this IP, or null when clean. */
  feeds: (ip: string) => string[] | null;
  /** Cached AbuseIPDB row for this IP, or undefined when not cached. */
  abuse: (ip: string) => { abuse_score: number | null; abuse_reports: number | null } | undefined;
  /** Persistent device name for a MAC, if known. */
  clientName?: (mac: string) => string | null;
};

/**
 * STA-TRACKER association blobs are stored in firewall_events (legacy: the
 * Internal view used to read kind=internal from that table) but they are
 * Wi-Fi events, not firewall decisions. Never export them.
 */
export function isExportableFirewallRow(row: FirewallEventRow): boolean {
  const mt = (row.message_type ?? "").toUpperCase();
  if (mt.startsWith("STA_")) return false;
  if ((row.rule ?? "").trim().toUpperCase() === "STA-TRACKER") return false;
  return true;
}

export function buildExportedEvent(
  row: FirewallEventRow,
  lookup: ThreatLookup,
): ExportedFirewallEvent {
  const raw = parseRaw(row.raw_json);
  const chain = chainFromRow(row.rule, raw);
  const { srcZone, dstZone } = deriveZones(row, raw, chain);
  const ext = externalIpOf(row);
  const abuse = ext ? lookup.abuse(ext) : undefined;
  const feeds = ext ? lookup.feeds(ext) : null;

  return {
    schema: "firesight.firewall-event.v1",
    kind: (row.message_type ?? "").toUpperCase() === "UNIFI_CEF_FIREWALL" ? "cef" : "iptables",
    event_id: row.id,
    ts: row.time,
    time: new Date(row.time).toISOString(),
    count: 1,
    action: row.action ? row.action.toLowerCase() : null,
    direction: deriveDirection(row, raw, chain),
    rule: row.rule ?? null,
    rule_tag: ruleTagOf(row, raw, chain),
    src_ip: row.src_ip ?? null,
    src_port: row.src_port ?? null,
    dst_ip: row.dst_ip ?? null,
    dst_port: row.dst_port ?? null,
    proto: row.proto ?? null,
    src_zone: srcZone,
    dst_zone: dstZone,
    src_interface: raw.in ?? null,
    dst_interface: raw.out ?? null,
    client_mac: row.client_mac ?? null,
    client_name: row.client_mac && lookup.clientName ? lookup.clientName(row.client_mac) : null,
    event_type: row.event_type ?? null,
    message_type: row.message_type ?? null,
    reason: row.reason ?? raw.signature ?? null,
    threat: assessThreat({
      externalIp: ext,
      feedSources: feeds,
      abuseScore: abuse?.abuse_score,
      abuseReports: abuse?.abuse_reports,
    }),
  };
}

// ---- Filtering -----------------------------------------------------------

export function matchesExportFilter(
  ev: ExportedFirewallEvent,
  cfg: Pick<LogExportSettings, "actions" | "directions" | "minThreatScore">,
): boolean {
  const actions = cfg.actions ?? [];
  if (actions.length) {
    const a = (ev.action ?? "unknown").toLowerCase();
    if (!actions.some((x) => String(x).toLowerCase() === a)) return false;
  }
  const directions = cfg.directions ?? [];
  if (directions.length) {
    if (!directions.some((x) => String(x).toLowerCase() === ev.direction)) return false;
  }
  const min = Number(cfg.minThreatScore) || 0;
  if (min > 0) {
    if (ev.threat.score == null || ev.threat.score < min) return false;
  }
  return true;
}

// ---- Rotation helpers ----------------------------------------------------

export type ExportFileInfo = { name: string; size: number; mtime: number; rotated: boolean };

/** Current + rotated files for the configured base name, newest generation first. */
export function listExportFiles(dir: string, fileName: string): ExportFileInfo[] {
  if (!existsSync(dir)) return [];
  const base = basename(fileName);
  const out: ExportFileInfo[] = [];
  for (const name of readdirSync(dir)) {
    if (name !== base && !new RegExp(`^${escapeRe(base)}\\.\\d+$`).test(name)) continue;
    const st = statSync(join(dir, name));
    if (!st.isFile()) continue;
    out.push({ name, size: st.size, mtime: st.mtimeMs, rotated: name !== base });
  }
  return out.sort((a, b) => (a.rotated === b.rotated ? a.name.localeCompare(b.name) : a.rotated ? 1 : -1));
}

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Rotate <fileName> -> .1 (shifting older generations up) and remove anything
 * beyond maxFiles total files (current + rotations).
 */
export function rotateExportFiles(dir: string, fileName: string, maxFiles: number): void {
  const keep = Math.max(1, Math.floor(maxFiles));
  const base = join(dir, fileName);
  if (!existsSync(base)) return;
  if (keep <= 1) {
    // Only the current file is kept — truncate it in place.
    try { writeFileSync(base, "", "utf8"); } catch { /* best-effort */ }
    return;
  }
  // Allowed files after rotation: base, .1 ... .(keep-1).
  for (let i = keep; i < keep + 100; i++) {
    const p = `${base}.${i}`;
    if (existsSync(p)) {
      try { unlinkSync(p); } catch { /* best-effort */ }
    }
  }
  // Delete the oldest allowed generation, then shift the rest up.
  const oldest = `${base}.${keep - 1}`;
  if (existsSync(oldest)) {
    try { unlinkSync(oldest); } catch { /* best-effort */ }
  }
  for (let i = keep - 2; i >= 1; i--) {
    const from = `${base}.${i}`;
    if (!existsSync(from)) continue;
    try { renameSync(from, `${base}.${i + 1}`); } catch { /* best-effort */ }
  }
  try { renameSync(base, `${base}.1`); } catch { /* best-effort */ }
}

/** Delete rotated files older than retentionDays (0 disables). Never touches the current file. */
export function pruneOldExportFiles(dir: string, fileName: string, retentionDays: number, now = Date.now()): number {
  if (!retentionDays || retentionDays <= 0) return 0;
  let removed = 0;
  for (const f of listExportFiles(dir, fileName)) {
    if (!f.rotated) continue;
    if (now - f.mtime > retentionDays * 86_400_000) {
      try { unlinkSync(join(dir, f.name)); removed++; } catch { /* best-effort */ }
    }
  }
  return removed;
}

// ---- Exporter ------------------------------------------------------------

export type ExportStatus = {
  enabled: boolean;
  dir: string;
  file: string;
  cursor: number | null;
  written: number;
  filtered: number;
  collapsed: number;
  rotated: number;
  lastWriteAt: number | null;
  lastTickAt: number | null;
  lastError: string | null;
  files: ExportFileInfo[];
};

type ExporterOpts = {
  db: Database.Database;
  getConfig: () => LogExportSettings;
  threatFeeds: { lookup: (ip: string) => string[] | null };
  tickMs?: number;
  batchSize?: number;
  maxBatchesPerTick?: number;
  logger?: { info: (msg: string) => void; warn: (msg: string) => void };
};

const CURSOR_FILE = ".firesight-export-cursor.json";

export class FirewallLogExporter {
  private db: Database.Database;
  private getConfig: () => LogExportSettings;
  private lookup: ThreatLookup;
  private tickMs: number;
  private batchSize: number;
  private maxBatchesPerTick: number;
  private logger: { info: (msg: string) => void; warn: (msg: string) => void };
  private timer: NodeJS.Timeout | null = null;

  private cursor: number | null = null;
  private cursorLoadedFor: string | null = null;
  private currentSize = 0;
  private currentTarget: string | null = null;

  private stats = {
    written: 0,
    filtered: 0,
    collapsed: 0,
    rotated: 0,
    lastWriteAt: null as number | null,
    lastTickAt: null as number | null,
    lastError: null as string | null,
  };

  private selAbuse: ReturnType<Database.Database["prepare"]>;
  private selClientName: ReturnType<Database.Database["prepare"]>;

  constructor(opts: ExporterOpts) {
    this.db = opts.db;
    this.getConfig = opts.getConfig;
    this.tickMs = opts.tickMs ?? 2000;
    this.batchSize = opts.batchSize ?? 2000;
    this.maxBatchesPerTick = opts.maxBatchesPerTick ?? 10;
    this.logger = opts.logger ?? { info: () => {}, warn: (m) => console.warn(m) };
    this.lookup = {
      feeds: (ip) => opts.threatFeeds.lookup(ip),
      abuse: (ip) => {
        try {
          return this.selAbuse.get(ip) as { abuse_score: number | null; abuse_reports: number | null } | undefined;
        } catch {
          return undefined;
        }
      },
      clientName: (mac) => {
        try {
          const r = this.selClientName.get(mac) as { name: string } | undefined;
          return r?.name ?? null;
        } catch {
          return null;
        }
      },
    };
    this.selAbuse = this.db.prepare(
      "SELECT abuse_score, abuse_reports FROM ip_enrichment WHERE ip = ?",
    );
    this.selClientName = this.db.prepare("SELECT name FROM client_name_cache WHERE mac = ?");
  }

  start(): void {
    if (this.timer) return;
    this.timer = setInterval(() => {
      try {
        this.tick();
      } catch (err) {
        this.stats.lastError = err instanceof Error ? err.message : String(err);
        this.logger.warn(`[export] tick failed: ${this.stats.lastError}`);
      }
    }, this.tickMs);
    // Kick once on boot so a freshly enabled exporter doesn't wait a full tick.
    queueMicrotask(() => {
      try { this.tick(); } catch (err) {
        this.stats.lastError = err instanceof Error ? err.message : String(err);
      }
    });
  }

  stop(): void {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }

  /** Run a single export pass. Returns the number of lines written. */
  tick(): number {
    this.stats.lastTickAt = Date.now();
    const cfg = this.getConfig();
    const dir = cfg.dir || "/data/logs";
    const fileName = cfg.fileName || "firewall-events.jsonl";
    const target = join(dir, fileName);

    if (!cfg.enabled) {
      // Advance the cursor so re-enabling does not replay everything that
      // arrived while the export was switched off.
      const maxRow = this.db.prepare("SELECT MAX(id) AS maxId FROM firewall_events").get() as
        | { maxId: number | null }
        | undefined;
      const maxId = maxRow?.maxId ?? 0;
      if (maxId > (this.cursor ?? 0) || this.cursor == null) {
        this.cursor = maxId;
        try { this.saveCursor(dir); } catch { /* best-effort */ }
      }
      return 0;
    }

    mkdirSync(dir, { recursive: true });
    this.loadCursor(dir);

    if (this.currentTarget !== target) {
      this.currentTarget = target;
      try { this.currentSize = existsSync(target) ? statSync(target).size : 0; } catch { this.currentSize = 0; }
    } else if (existsSync(target)) {
      // Another writer/rotation may have changed the file underneath us.
      try {
        const size = statSync(target).size;
        if (size < this.currentSize) this.currentSize = size;
      } catch { /* ignore */ }
    }

    const maxBytes = Math.max(1024, Math.floor(Number(cfg.maxFileMb || 10) * 1024 * 1024));
    const maxFiles = Math.max(1, Math.floor(Number(cfg.maxFiles || 5)));
    const retentionDays = Math.max(0, Math.floor(Number(cfg.retentionDays || 0)));

    let written = 0;
    let cursorMoved = false;

    if (this.cursor == null) this.cursor = 0;

    for (let batchNo = 0; batchNo < this.maxBatchesPerTick; batchNo++) {
      const rows = this.db
        .prepare("SELECT * FROM firewall_events WHERE id > ? ORDER BY id ASC LIMIT ?")
        .all(this.cursor, this.batchSize) as FirewallEventRow[];
      if (!rows.length) break;

      const events: ExportedFirewallEvent[] = [];
      const collapse = cfg.collapseDuplicates !== false;
      const seen = new Map<string, ExportedFirewallEvent>();
      for (const row of rows) {
        if (!isExportableFirewallRow(row)) {
          this.stats.filtered++;
          continue;
        }
        const ev = buildExportedEvent(row, this.lookup);
        if (!matchesExportFilter(ev, cfg)) {
          this.stats.filtered++;
          continue;
        }
        if (collapse) {
          // Collapse identical per-packet rows from the same timestamp (the
          // UDR logs each blocked packet separately: same src/dst/port/action).
          const key = [
            ev.ts, ev.kind, ev.action, ev.direction, ev.rule,
            ev.src_ip, ev.src_port, ev.dst_ip, ev.dst_port, ev.proto,
            ev.src_zone, ev.dst_zone, ev.client_mac,
          ].join("|");
          const prev = seen.get(key);
          if (prev) {
            prev.count += 1;
            this.stats.collapsed += 1;
            continue;
          }
          seen.set(key, ev);
        }
        events.push(ev);
      }
      // Serialize after duplicate collapsing so the `count` reflects merged rows.
      const lines = events.map((ev) => JSON.stringify(ev));

      // Append (rotating by size before each line batch would overflow).
      let chunk: string[] = [];
      const flush = () => {
        if (!chunk.length) return;
        const payload = chunk.join("\n") + "\n";
        appendFileSync(target, payload, "utf8");
        this.currentSize += Buffer.byteLength(payload);
        written += chunk.length;
        chunk = [];
      };
      for (const line of lines) {
        const lineBytes = Buffer.byteLength(line) + 1;
        if (this.currentSize > 0 && this.currentSize + lineBytes > maxBytes) {
          flush();
          rotateExportFiles(dir, fileName, maxFiles);
          this.stats.rotated++;
          pruneOldExportFiles(dir, fileName, retentionDays);
          this.currentSize = 0;
        }
        chunk.push(line);
      }
      flush();

      this.cursor = rows[rows.length - 1].id;
      cursorMoved = true;
    }

    if (cursorMoved) {
      this.saveCursor(dir);
      if (written > 0) {
        this.stats.written += written;
        this.stats.lastWriteAt = Date.now();
        this.logger.info(`[export] wrote ${written} event(s) to ${target}`);
      }
    }
    this.stats.lastError = null;
    return written;
  }

  status(): ExportStatus {
    const cfg = this.getConfig();
    const dir = cfg.dir || "/data/logs";
    const fileName = cfg.fileName || "firewall-events.jsonl";
    return {
      enabled: !!cfg.enabled,
      dir,
      file: join(dir, fileName),
      cursor: this.cursor,
      ...this.stats,
      files: listExportFiles(dir, fileName),
    };
  }

  private cursorPath(dir: string): string {
    return join(dir, CURSOR_FILE);
  }

  private loadCursor(dir: string): void {
    if (this.cursorLoadedFor === dir) return;
    this.cursorLoadedFor = dir;
    const p = this.cursorPath(dir);
    if (existsSync(p)) {
      try {
        const j = JSON.parse(readFileSync(p, "utf8")) as { lastId?: unknown };
        if (typeof j.lastId === "number" && Number.isFinite(j.lastId)) {
          this.cursor = j.lastId;
          return;
        }
      } catch { /* fall through to max(id) */ }
    }
    // No cursor yet: start at the current end of the table (no history backfill).
    const maxRow = this.db.prepare("SELECT MAX(id) AS maxId FROM firewall_events").get() as
      | { maxId: number | null }
      | undefined;
    this.cursor = maxRow?.maxId ?? 0;
    try { this.saveCursor(dir); } catch { /* best-effort */ }
  }

  private saveCursor(dir: string): void {
    mkdirSync(dir, { recursive: true });
    const p = this.cursorPath(dir);
    const tmp = `${p}.tmp`;
    writeFileSync(tmp, JSON.stringify({ lastId: this.cursor ?? 0 }), "utf8");
    renameSync(tmp, p);
  }
}
