// Known / trusted addresses and devices.
//
// Admins can mark an IP, CIDR or MAC as "known" (e.g. the AWS STUN/TURN
// endpoints, workplace scanners, a new home device). Known targets are shown
// with a neutral label and excluded from threat counts, analytics, the
// risky-allowed view and the new-device radar.

import type Database from "better-sqlite3";

export type KnownKind = "ip" | "cidr" | "mac";

export type KnownTarget = {
  id: number;
  kind: KnownKind;
  value: string;
  label: string | null;
  note: string | null;
  createdAt: number;
};

function ipv4ToInt(ip: string): number | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip.trim());
  if (!m) return null;
  const nums = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (nums.some((n) => n < 0 || n > 255)) return null;
  return ((nums[0] * 256 + nums[1]) * 256 + nums[2]) * 256 + nums[3];
}

export function normalizeKnownValue(kind: KnownKind, raw: string): string | null {
  const v = raw.trim();
  if (kind === "ip") {
    const n = ipv4ToInt(v);
    if (n == null) return null;
    return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
  }
  if (kind === "cidr") {
    const m = /^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\/(\d{1,2})$/.exec(v);
    if (!m) return null;
    const base = ipv4ToInt(m[1]);
    const bits = Number(m[2]);
    if (base == null || bits < 0 || bits > 32) return null;
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    const net = (base & mask) >>> 0;
    const canon = [(net >>> 24) & 255, (net >>> 16) & 255, (net >>> 8) & 255, net & 255].join(".");
    return `${canon}/${bits}`;
  }
  // mac
  const hex = v.toLowerCase().replace(/-/g, ":").replace(/[^0-9a-f:]/g, "");
  const parts = hex.split(":");
  if (parts.length !== 6 || parts.some((p) => p.length !== 2)) return null;
  return parts.join(":");
}

type KnownRow = {
  id: number; kind: string; value: string; label: string | null;
  note: string | null; created_at: number;
};

function fromRow(r: KnownRow): KnownTarget {
  return {
    id: r.id, kind: r.kind as KnownKind, value: r.value,
    label: r.label, note: r.note, createdAt: r.created_at,
  };
}

export function listKnown(db: Database.Database): KnownTarget[] {
  try {
    const rows = db
      .prepare("SELECT id, kind, value, label, note, created_at FROM known_targets ORDER BY created_at DESC, id DESC")
      .all() as KnownRow[];
    return rows.map(fromRow);
  } catch {
    return [];
  }
}

export function upsertKnown(
  db: Database.Database,
  input: { kind: KnownKind; value: string; label?: string | null; note?: string | null },
): { ok: true; entry: KnownTarget } | { ok: false; error: string } {
  const kind = input.kind;
  if (kind !== "ip" && kind !== "cidr" && kind !== "mac") {
    return { ok: false, error: "kind must be ip, cidr or mac" };
  }
  const value = normalizeKnownValue(kind, String(input.value ?? ""));
  if (!value) return { ok: false, error: `invalid ${kind} value` };
  const label = input.label != null ? String(input.label).trim().slice(0, 80) || null : null;
  const note = input.note != null ? String(input.note).trim().slice(0, 300) || null : null;
  const now = Date.now();
  const existing = db
    .prepare("SELECT id FROM known_targets WHERE kind = ? AND value = ?")
    .get(kind, value) as { id: number } | undefined;
  if (existing) {
    db.prepare("UPDATE known_targets SET label = ?, note = ? WHERE id = ?")
      .run(label ?? null, note ?? null, existing.id);
  } else {
    db.prepare("INSERT INTO known_targets (kind, value, label, note, created_at) VALUES (?, ?, ?, ?, ?)")
      .run(kind, value, label, note, now);
  }
  const row = db
    .prepare("SELECT id, kind, value, label, note, created_at FROM known_targets WHERE kind = ? AND value = ?")
    .get(kind, value) as KnownRow;
  return { ok: true, entry: fromRow(row) };
}

export function removeKnown(db: Database.Database, id: number): boolean {
  try {
    const info = db.prepare("DELETE FROM known_targets WHERE id = ?").run(id);
    return info.changes > 0;
  } catch {
    return false;
  }
}

export type KnownMatcher = {
  entries: KnownTarget[];
  matchIp: (ip: string | null | undefined) => KnownTarget | null;
  matchMac: (mac: string | null | undefined) => KnownTarget | null;
};

export function buildKnownMatcher(db: Database.Database): KnownMatcher {
  const entries = listKnown(db);
  const ipMap = new Map<string, KnownTarget>();
  const macMap = new Map<string, KnownTarget>();
  const cidrs: Array<{ start: number; end: number; entry: KnownTarget }> = [];
  for (const e of entries) {
    if (e.kind === "ip") ipMap.set(e.value, e);
    else if (e.kind === "mac") macMap.set(e.value, e);
    else if (e.kind === "cidr") {
      const [base, bitsRaw] = e.value.split("/");
      const baseInt = ipv4ToInt(base);
      const bits = Number(bitsRaw);
      if (baseInt == null || !Number.isFinite(bits)) continue;
      const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
      const start = (baseInt & mask) >>> 0;
      const end = (start | (~mask >>> 0)) >>> 0;
      cidrs.push({ start, end, entry: e });
    }
  }
  return {
    entries,
    matchIp(ip) {
      if (!ip) return null;
      const exact = ipMap.get(ip);
      if (exact) return exact;
      const n = ipv4ToInt(ip);
      if (n == null) return null;
      for (const c of cidrs) {
        if (n >= c.start && n <= c.end) return c.entry;
      }
      return null;
    },
    matchMac(mac) {
      if (!mac) return null;
      const norm = normalizeKnownValue("mac", mac);
      return norm ? macMap.get(norm) ?? null : null;
    },
  };
}
