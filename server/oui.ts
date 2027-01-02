// Local OUI (MAC vendor) lookup backed by the IEEE OUI CSV.
//
// Downloaded best-effort to `ouiFile` (default: next to the SQLite DB) and
// refreshed monthly. When the file is unavailable the lookup returns null and
// the UI simply falls back to names/hostnames — no hard dependency.

import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";

const OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv";
const REFRESH_MS = 30 * 24 * 60 * 60 * 1000;

export function parseOuiCsv(text: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const line of text.split(/\r?\n/)) {
    if (!line || line.startsWith("Registry,")) continue;
    const cols = splitCsvLine(line);
    if (cols.length < 3) continue;
    const assignment = (cols[1] ?? "").replace(/[^0-9A-Fa-f]/g, "").toUpperCase();
    const vendor = (cols[2] ?? "").trim();
    if (assignment.length === 6 && vendor) out.set(assignment, vendor);
  }
  return out;
}

function splitCsvLine(line: string): string[] {
  const out: string[] = [];
  let cur = "";
  let inQuotes = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inQuotes) {
      if (ch === '"') {
        if (line[i + 1] === '"') { cur += '"'; i++; }
        else inQuotes = false;
      } else cur += ch;
    } else if (ch === '"') inQuotes = true;
    else if (ch === ",") { out.push(cur); cur = ""; }
    else cur += ch;
  }
  out.push(cur);
  return out;
}

export function macPrefix(mac: string): string | null {
  const hex = mac.toLowerCase().replace(/[^0-9a-f]/g, "");
  if (hex.length < 6) return null;
  return hex.slice(0, 6).toUpperCase();
}

export class OuiLookup {
  private map: Map<string, string> | null = null;
  private loading: Promise<void> | null = null;
  private lastError: string | null = null;

  constructor(
    private file: string,
    private opts: { fetchFn?: typeof fetch; logger?: (msg: string) => void } = {},
  ) {}

  private loadFromDisk() {
    try {
      if (!existsSync(this.file)) return;
      this.map = parseOuiCsv(readFileSync(this.file, "utf8"));
    } catch (err) {
      this.lastError = err instanceof Error ? err.message : String(err);
    }
  }

  private needsRefresh(): boolean {
    try {
      if (!existsSync(this.file)) return true;
      return Date.now() - statSync(this.file).mtimeMs > REFRESH_MS;
    } catch {
      return true;
    }
  }

  private async refresh(): Promise<void> {
    if (this.loading) return this.loading;
    this.loading = (async () => {
      try {
        const fetchFn = this.opts.fetchFn ?? fetch;
        const res = await fetchFn(OUI_URL, {
          headers: { "User-Agent": "unifi-insights-hub/1.0 (+oui)" },
          signal: AbortSignal.timeout(30_000),
        });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        const text = await res.text();
        const map = parseOuiCsv(text);
        if (map.size < 1000 && !text.startsWith("Registry,Assignment")) {
          throw new Error(`unexpected OUI CSV (${map.size} rows)`);
        }
        mkdirSync(dirname(this.file), { recursive: true });
        writeFileSync(this.file, text, "utf8");
        this.map = map;
        this.lastError = null;
      } catch (err) {
        this.lastError = err instanceof Error ? err.message : String(err);
        this.opts.logger?.(`[oui] refresh failed: ${this.lastError}`);
        if (!this.map) this.loadFromDisk();
      } finally {
        this.loading = null;
      }
    })();
    return this.loading;
  }

  /** Load from disk if needed; kick off a background refresh when stale. */
  init(): void {
    if (!this.map) this.loadFromDisk();
    if (this.needsRefresh()) void this.refresh();
  }

  status() {
    return { loaded: !!this.map, entries: this.map?.size ?? 0, lastError: this.lastError };
  }

  lookup(mac: string | null | undefined): string | null {
    if (!mac) return null;
    if (!this.map) this.loadFromDisk();
    const prefix = macPrefix(mac);
    if (!prefix) return null;
    return this.map?.get(prefix) ?? null;
  }
}
