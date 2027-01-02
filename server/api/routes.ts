import type Database from "better-sqlite3";
import type { FastifyInstance } from "fastify";
import { basename, resolve as resolvePath } from "node:path";

import {
  dbStats,
  firewallBuckets,
  getAllClientNames,
  getSnapshot,
  recentFirewall,
  recentSyslog,
  syslogBuckets,
  syslogCountSince,
} from "../db/queries.ts";
import { internalEventBuckets, internalEvents } from "../db/internal-events.ts";
import { clientDetails } from "../syslog/enrichers.ts";
import type { makeAuth } from "../auth.ts";
import type { ConfigStore } from "../config.ts";
import { UnifiManager } from "../unifi/manager.ts";
import type { ThreatFeedManager } from "../threat/feeds.ts";
import type { FirewallLogExporter } from "../export/firewall-log.ts";
import {
  abuseBlockQuota,
  abuseQuota,
  abuseQuotaExhausted,
  checkBlockQuotaExhausted,
  markRateLimited,
  updateQuotaFromHeaders,
} from "../threat/quota.ts";
import { analytics } from "../db/analytics.ts";
import type { EnrichmentWorker } from "../threat/enrichment.ts";
import { buildKnownMatcher, listKnown, normalizeKnownValue, removeKnown, upsertKnown } from "../db/known.ts";
import { configChanges, ipDetail, mapCountries, newDevices, riskyAllowed } from "../db/insights.ts";
import type { OuiLookup } from "../oui.ts";
import type { KnownKind } from "../db/known.ts";

type RetentionState = {
  last: null | {
    at: number;
    bySyslogAge: number;
    byFirewallAge: number;
    bySize: number;
    sizeBytesBefore: number;
    sizeBytesAfter: number;
    vacuumed: boolean;
  };
};

type Deps = {
  db: Database.Database;
  auth: ReturnType<typeof makeAuth>;
  config: ConfigStore;
  unifi: UnifiManager;
  retention: { state: RetentionState; run: () => void };
  threatFeeds: ThreatFeedManager;
  exporter: FirewallLogExporter;
  enrichment: EnrichmentWorker;
  oui?: OuiLookup;
  disableAuth?: boolean;
};

function getSessionMaxAgeSec(): number {
  const raw = Number(process.env.SESSION_MAX_AGE_DAYS);
  const days = Number.isFinite(raw) && raw > 0 ? Math.min(3650, raw) : 7;
  return Math.max(60, Math.floor(days * 60 * 60 * 24));
}

export async function registerApi(
  app: FastifyInstance,
  { db, auth, config, unifi, retention, threatFeeds, exporter, enrichment, oui, disableAuth = false }: Deps,
) {
  // ---- auth ----
  app.post<{ Body: { username: string; password: string } }>("/api/login", async (req, reply) => {
    if (disableAuth) return { ok: true, mustChange: false, authDisabled: true };
    const { username, password } = req.body ?? ({} as Record<string, string>);
    if (!username || !password) return reply.code(400).send({ ok: false });
    const result = auth.checkCredentials(username, password);
    if (!result.ok) return reply.code(401).send({ ok: false });
    const cookie = auth.issueCookie();
    const maxAge = getSessionMaxAgeSec();
    reply.setCookie(auth.cookieName, cookie, {
      path: "/", httpOnly: true, sameSite: "lax", maxAge,
    });
    reply.setCookie("unifi_user", username, {
      path: "/", httpOnly: true, sameSite: "lax", maxAge,
    });
    return { ok: true, mustChange: result.mustChange };
  });

  app.get("/api/me", async (req) => {
    if (disableAuth) {
      return { ok: true, authDisabled: true, username: null, mustChange: false };
    }
    const cookies = req.cookies as Record<string, string | undefined>;
    const status = auth.getUserStatus(cookies["unifi_user"]);
    return { ok: true, authDisabled: false, username: status.username, mustChange: status.mustChange };
  });

  app.post<{ Body: { currentPassword: string; newPassword: string } }>(
    "/api/change-password",
    async (req, reply) => {
      if (disableAuth) {
        return reply.code(400).send({ ok: false, error: "authentication is disabled" });
      }
      const cookies = req.cookies as Record<string, string | undefined>;
      if (!auth.verifyCookie(cookies[auth.cookieName])) {
        return reply.code(401).send({ ok: false, error: "unauthorized" });
      }
      const username = cookies["unifi_user"];
      if (!username) return reply.code(401).send({ ok: false, error: "no session user" });
      const { currentPassword, newPassword } = req.body ?? ({} as Record<string, string>);
      if (!currentPassword || !newPassword) {
        return reply.code(400).send({ ok: false, error: "missing fields" });
      }
      const res = auth.changePassword(username, currentPassword, newPassword);
      if (!res.ok) return reply.code(400).send(res);
      return { ok: true };
    },
  );

  app.post("/api/logout", async (_req, reply) => {
    reply.clearCookie(auth.cookieName, { path: "/" });
    reply.clearCookie("unifi_user", { path: "/" });
    return { ok: true };
  });

  app.addHook("preHandler", async (req, reply) => {
    if (disableAuth) return;
    const path = req.url.split("?")[0];
    if (!path.startsWith("/api/")) return;
    if (
      path === "/api/login" ||
      path === "/api/logout" ||
      path === "/api/health" ||
      path === "/api/change-password" ||
      path.startsWith("/api/_debug/")
    ) return;
    const cookie = (req.cookies as Record<string, string | undefined>)[auth.cookieName];
    if (!auth.verifyCookie(cookie)) return reply.code(401).send({ ok: false, error: "unauthorized" });
  });

  const summarize = (v: any): unknown => {
    const redactKey = (k: string) => /pass|token|secret|cookie|csrf|authorization/i.test(k);
    const scalar = (x: any) => {
      if (typeof x === "string") return x.length > 120 ? `${x.slice(0, 120)}…` : x;
      return x;
    };
    const sampleObject = (o: Record<string, any>) => Object.fromEntries(
      Object.entries(o)
        .filter(([k]) => !redactKey(k))
        .slice(0, 30)
        .map(([k, val]) => [k, Array.isArray(val) ? `[array:${val.length}]` : val && typeof val === "object" ? `[object:${Object.keys(val).slice(0, 12).join(",")}]` : scalar(val)]),
    );
    if (v == null) return { present: false };
    if (Array.isArray(v)) return {
      present: true,
      kind: "array",
      length: v.length,
      firstKeys: v[0] && typeof v[0] === "object" ? Object.keys(v[0]).slice(0, 50) : [],
      first: v[0] && typeof v[0] === "object" ? sampleObject(v[0]) : scalar(v[0]),
    };
    if (typeof v !== "object") return { present: true, kind: typeof v, value: scalar(v) };
    const out: Record<string, unknown> = { present: true, kind: "object", keys: Object.keys(v).slice(0, 60), sample: sampleObject(v) };
    for (const key of ["data", "events", "items", "results", "by_app", "by_cat", "applications", "categories"]) {
      if (Array.isArray(v[key])) out[key] = summarize(v[key]);
    }
    return out;
  };

  // Liveness probe — used by Docker HEALTHCHECK.
  app.get("/api/health", async () => {
    const stats = dbStats(db);
    return {
      ok: true,
      uptimeSec: Math.round(process.uptime()),
      db: stats,
      retention: { config: config.get().retention, last: retention.state.last },
      unifi: unifi.getStatus(),
    };
  });

  // ---- Settings (persistent config in /data/config.json) ----
  app.get("/api/settings", async () => ({
    ...config.publicView(),
    unifiStatus: unifi.getStatus(),
  }));

  app.put<{
    Body: {
      unifi?: Partial<{ host: string; user: string; password: string; site: string; enabled: boolean; apiKey: string }>;
      retention?: Partial<{
        retentionDays: number; retentionFirewallDays: number;
        maxDbMb: number; intervalMin: number; vacuumHours: number;
      }>;
      noiseFilter?: Partial<{ enabled: boolean; action: "drop" | "downgrade"; patterns: string[] }>;
      threatIntel?: Partial<{
        abuseIpdbKey: string;
        feeds: Record<string, boolean>;
        checkOnMiss: boolean;
        autoEnrich: boolean;
        autoEnrichMaxPerHour: number;
        cacheTtlDays: number;
        checkBlockPerDay: number;
      }>;
      syslog?: Partial<{ tzOffsetMinutes: number; useArrivalTime: boolean }>;
      logExport?: Partial<{
        enabled: boolean;
        dir: string;
        fileName: string;
        actions: string[];
        directions: string[];
        minThreatScore: number;
        maxFileMb: number;
        maxFiles: number;
        retentionDays: number;
        collapseDuplicates: boolean;
      }>;
    };
  }>("/api/settings", async (req, reply) => {
    const body = req.body ?? {};
    const current = config.get();
    const patch: Parameters<typeof config.update>[0] = {};
    if (body.unifi) {
      patch.unifi = {
        ...current.unifi,
        ...body.unifi,
        // Empty-string password from the form means "leave existing password"
        password:
          body.unifi.password === undefined || body.unifi.password === ""
            ? current.unifi.password
            : body.unifi.password,
        apiKey:
          body.unifi.apiKey === undefined || body.unifi.apiKey === ""
            ? current.unifi.apiKey
            : String(body.unifi.apiKey).trim().slice(0, 256),
      };
    }
    if (body.retention) {
      const r = { ...current.retention, ...body.retention };
      const clamp = (n: number, min: number, max: number) =>
        Math.min(max, Math.max(min, Math.floor(Number(n) || 0)));
      r.retentionDays = clamp(r.retentionDays, 0, 3650);
      r.retentionFirewallDays = clamp(r.retentionFirewallDays, 0, 3650);
      r.maxDbMb = clamp(r.maxDbMb, 16, 1024 * 1024);
      r.intervalMin = clamp(r.intervalMin, 1, 1440);
      r.vacuumHours = clamp(r.vacuumHours, 1, 24 * 30);
      patch.retention = r;
    }
    if (body.noiseFilter) {
      const nf = { ...current.noiseFilter, ...body.noiseFilter };
      nf.action = nf.action === "downgrade" ? "downgrade" : "drop";
      nf.patterns = Array.isArray(nf.patterns)
        ? nf.patterns.map((s) => String(s)).filter(Boolean).slice(0, 100)
        : [];
      patch.noiseFilter = nf;
    }
    if (body.threatIntel) {
      // Empty string clears the key; undefined means "leave saved value".
      const incoming = body.threatIntel.abuseIpdbKey;
      const ti = {
        ...current.threatIntel,
        abuseIpdbKey:
          incoming === undefined
            ? current.threatIntel.abuseIpdbKey
            : String(incoming).trim().slice(0, 256),
        feeds: { ...current.threatIntel.feeds },
        checkOnMiss: current.threatIntel.checkOnMiss,
        autoEnrich: current.threatIntel.autoEnrich,
        autoEnrichMaxPerHour: current.threatIntel.autoEnrichMaxPerHour,
        cacheTtlDays: current.threatIntel.cacheTtlDays,
        checkBlockPerDay: current.threatIntel.checkBlockPerDay,
      };
      if (body.threatIntel.feeds && typeof body.threatIntel.feeds === "object") {
        for (const [k, v] of Object.entries(body.threatIntel.feeds)) {
          ti.feeds[String(k)] = !!v;
        }
      }
      if (typeof body.threatIntel.checkOnMiss === "boolean") {
        ti.checkOnMiss = body.threatIntel.checkOnMiss;
      }
      if (typeof body.threatIntel.autoEnrich === "boolean") {
        ti.autoEnrich = body.threatIntel.autoEnrich;
      }
      if (body.threatIntel.autoEnrichMaxPerHour != null) {
        const n = Math.floor(Number(body.threatIntel.autoEnrichMaxPerHour) || 0);
        ti.autoEnrichMaxPerHour = Math.min(1000, Math.max(0, n));
      }
      if (body.threatIntel.cacheTtlDays != null) {
        const n = Math.floor(Number(body.threatIntel.cacheTtlDays) || 0);
        ti.cacheTtlDays = Math.min(365, Math.max(1, n));
      }
      if (body.threatIntel.checkBlockPerDay != null) {
        const n = Math.floor(Number(body.threatIntel.checkBlockPerDay) || 0);
        ti.checkBlockPerDay = Math.min(5000, Math.max(0, n));
      }
      patch.threatIntel = ti;
    }
    if (body.syslog) {
      const s = { ...current.syslog, ...body.syslog };
      const n = Math.floor(Number(s.tzOffsetMinutes) || 0);
      s.tzOffsetMinutes = Math.min(840, Math.max(-840, n));
      s.useArrivalTime = !!s.useArrivalTime;
      patch.syslog = s;
    }
    if (body.logExport) {
      const e = { ...current.logExport, ...body.logExport };
      const clamp = (n: number, min: number, max: number) =>
        Math.min(max, Math.max(min, Math.floor(Number(n) || 0)));
      // The exporter may only write inside the /data volume.
      const dirInput = resolvePath(String(e.dir || "/data/logs"));
      e.dir = dirInput === "/data" || dirInput.startsWith("/data/") ? dirInput : "/data/logs";
      const fileInput = basename(String(e.fileName || "firewall-events.jsonl").trim());
      e.fileName = fileInput && fileInput !== "." && fileInput !== ".." ? fileInput.slice(0, 120) : "firewall-events.jsonl";
      const knownActions = new Set(["allow", "deny", "reject", "success", "failure"]);
      const knownDirections = new Set(["inbound", "outbound", "internal", "unknown"]);
      e.actions = Array.isArray(e.actions)
        ? Array.from(new Set(e.actions.map((s) => String(s).toLowerCase()).filter((a) => knownActions.has(a))))
        : [];
      e.directions = Array.isArray(e.directions)
        ? Array.from(new Set(e.directions.map((s) => String(s).toLowerCase()).filter((d) => knownDirections.has(d))))
        : [];
      e.enabled = !!e.enabled;
      e.minThreatScore = clamp(e.minThreatScore, 0, 100);
      e.maxFileMb = clamp(e.maxFileMb, 1, 1024);
      e.maxFiles = clamp(e.maxFiles, 1, 100);
      e.retentionDays = clamp(e.retentionDays, 0, 3650);
      e.collapseDuplicates = e.collapseDuplicates !== false;
      patch.logExport = e;
    }
    if (!patch.unifi && !patch.retention && !patch.noiseFilter && !patch.threatIntel && !patch.syslog && !patch.logExport) {
      return reply.code(400).send({ ok: false, error: "no changes" });
    }
    config.update(patch);
    return { ok: true, ...config.publicView(), unifiStatus: unifi.getStatus() };
  });

  // One-shot connection test (uses the form values, not the saved ones).
  app.post<{ Body: { host: string; user: string; password: string; site?: string } }>(
    "/api/settings/test-unifi",
    async (req) => {
      const { host, user, password, site } = req.body ?? ({} as Record<string, string>);
      if (!host || !user) return { ok: false, error: "host and user required" };
      // Empty password = use saved one
      const effective = password || config.get().unifi.password;
      if (!effective) return { ok: false, error: "password required" };
      return UnifiManager.test({ host, user, password: effective, site: site || "default" });
    },
  );

  // Read current retention policy + last run summary.
  app.get("/api/retention", async () => ({
    config: config.get().retention,
    last: retention.state.last,
    db: dbStats(db),
  }));

  // Force a retention pass immediately. Useful from the Settings page.
  app.post("/api/retention/run", async () => {
    retention.run();
    return { ok: true, last: retention.state.last, db: dbStats(db) };
  });

  // ---- UniFi-derived data (all live-mapped via server/unifi/mappers.ts) ----
  // Pages also have client-side mock fallback when unifi.lastOk = false.
  const snap = <T>(table: string) => getSnapshot<T>(db, table);

  const requireLive = () => unifi.getStatus().lastOk;

  app.get("/api/overview", async () => {
    // Always return a real (possibly empty) object — the dashboard is
    // syslog-driven and must never fall back to mock client data just because
    // the UniFi controller poll is momentarily offline.
    if (!requireLive()) {
      return {
        totalClients: 0,
        wired: 0,
        wireless: 0,
        avgSatisfaction: 0,
        currentRx: 0,
        currentTx: 0,
        topTalkers: [],
      };
    }
    const clients = snap<unknown[]>("unifi_clients_snapshot") ?? [];
    const devices = snap<unknown[]>("unifi_devices_snapshot") ?? [];
    const health = snap<unknown[]>("unifi_health_snapshot") ?? [];
    const { mapOverview } = await import("../unifi/mappers.ts");
    return mapOverview(clients, devices, health);
  });

  app.get("/api/clients", async (_req, reply) => {
    if (!requireLive()) return reply.code(204).send();
    const { mapClients } = await import("../unifi/mappers.ts");
    return mapClients(snap<unknown[]>("unifi_clients_snapshot") ?? []);
  });

  // Per-client enrichment derived from syslog: MAC↔IP history, DHCP-known
  // hostname, and Wi-Fi auth-event timeline. Always live from the local DB.
  app.get<{ Params: { mac: string } }>("/api/clients/:mac/details", async (req) => {
    return clientDetails(db, req.params.mac);
  });

  // Persistent MAC → name cache. Always available (no UniFi connection
  // required) so historical firewall / internal logs can resolve devices
  // that are currently offline or no longer in the live client list.
  app.get("/api/client-names", async () => {
    const rows = getAllClientNames(db);
    const map: Record<string, { name: string; source: string }> = {};
    for (const r of rows) map[r.mac] = { name: r.name, source: r.source };
    return { count: rows.length, names: map };
  });


  app.get("/api/devices", async (_req, reply) => {
    if (!requireLive()) return reply.code(204).send();
    return snap("unifi_devices_snapshot") ?? [];
  });

  app.get("/api/ports", async (_req, reply) => {
    if (!requireLive()) return reply.code(204).send();
    const { mapPorts } = await import("../unifi/mappers.ts");
    return mapPorts(snap("unifi_devices_snapshot"), snap("unifi_clients_snapshot"));
  });

  app.get("/api/firmware", async (_req, reply) => {
    if (!requireLive()) return reply.code(204).send();
    const { mapFirmware } = await import("../unifi/mappers.ts");
    return mapFirmware(snap("unifi_devices_snapshot"));
  });

  app.get("/api/topology", async (_req, reply) => {
    if (!requireLive()) return reply.code(204).send();
    const { mapTopology } = await import("../unifi/mappers.ts");
    return mapTopology(snap("unifi_devices_snapshot"));
  });

  app.get("/api/ssids", async (_req, reply) => {
    if (!requireLive()) return reply.code(204).send();
    const { mapSsids } = await import("../unifi/mappers.ts");
    return mapSsids(snap("unifi_devices_snapshot"));
  });

  app.get("/api/wan", async (_req, reply) => {
    if (!requireLive()) return reply.code(204).send();
    const { mapWan } = await import("../unifi/mappers.ts");
    return mapWan(snap("unifi_health_snapshot"), snap("unifi_devices_snapshot"));
  });

  app.get("/api/speedtest", async (_req, reply) => {
    if (!requireLive()) return reply.code(204).send();
    const { mapSpeedtests } = await import("../unifi/mappers.ts");
    return mapSpeedtests(snap("unifi_speedtest_snapshot"));
  });

  app.get("/api/events", async (_req, reply) => {
    if (!requireLive()) return reply.code(204).send();
    const { mapEvents } = await import("../unifi/mappers.ts");
    return mapEvents(snap("unifi_events_snapshot"));
  });

  app.get("/api/dpi", async (_req, reply) => {
    if (!requireLive()) return reply.code(204).send();
    const { mapDpi } = await import("../unifi/mappers.ts");
    return mapDpi(snap("unifi_dpi_snapshot"), snap("unifi_dpi_catalog_snapshot") as any);
  });

  // Debug: returns shape + small sanitized sample of each UniFi snapshot so we
  // can diagnose mapping issues from `docker exec` without a browser cookie.
  app.get("/api/_debug/snapshots", async () => {
    const keys = [
      "unifi_clients_snapshot",
      "unifi_devices_snapshot",
      "unifi_health_snapshot",
      "unifi_events_snapshot",
      "unifi_dpi_snapshot",
      "unifi_dpi_catalog_snapshot",
      "unifi_speedtest_snapshot",
    ];
    const out: Record<string, unknown> = {};
    for (const k of keys) {
      out[k] = summarize(snap(k));
    }
    return { ok: true, unifiStatus: unifi.getStatus(), snapshots: out };
  });

  app.get("/api/_debug/unifi", async () => {
    return {
      ok: true,
      status: unifi.getStatus(),
      probes: await unifi.diagnostics(),
    };
  });

  // Dump the first 2 raw events so we can see exact field names UniFi sends.
  app.get("/api/_debug/raw-events", async () => {
    const raw = snap("unifi_events_snapshot") as any;
    const list = Array.isArray(raw?.data) ? raw.data : Array.isArray(raw) ? raw : [];
    return { ok: true, count: list.length, sample: list.slice(0, 2) };
  });

  // Dump the first port from each device so we can see PoE/LLDP/error field names.
  app.get("/api/_debug/raw-ports", async () => {
    const raw = snap("unifi_devices_snapshot") as any;
    const devs: any[] = Array.isArray(raw?.data) ? raw.data : Array.isArray(raw) ? raw : [];
    return {
      ok: true,
      devices: devs.map((d) => ({
        name: d?.name ?? d?.mac,
        type: d?.type,
        portCount: Array.isArray(d?.port_table) ? d.port_table.length : 0,
        firstActivePort:
          (Array.isArray(d?.port_table) ? d.port_table : []).find((p: any) => p?.up) ??
          d?.port_table?.[0] ??
          null,
      })),
    };
  });

  app.get("/api/_debug/raw-speedtest", async () => {
    const raw = snap("unifi_speedtest_snapshot") as any;
    const list = Array.isArray(raw) ? raw : Array.isArray(raw?.data) ? raw.data : [];
    const { mapSpeedtests } = await import("../unifi/mappers.ts");
    const probe = await unifi.speedtestProbe();
    return { ok: true, count: list.length, sample: list.slice(0, 3), mapped: mapSpeedtests(list).slice(0, 3), probe };
  });



  // Dump raw DPI/traffic snapshot and mapped output for diagnosing empty Apps/DPI.
  app.get("/api/_debug/raw-dpi", async () => {
    const raw = snap("unifi_dpi_snapshot") as any;
    const catalog = snap("unifi_dpi_catalog_snapshot") as any;
    const { mapDpi } = await import("../unifi/mappers.ts");
    const mapped = mapDpi(raw, catalog);
    const list = Array.isArray(raw?.client_usage_by_app) ? raw.client_usage_by_app
      : Array.isArray(raw?.data?.client_usage_by_app) ? raw.data.client_usage_by_app
      : Array.isArray(raw?.data) ? raw.data
      : Array.isArray(raw) ? raw
      : [];
    const totals = Array.isArray(raw?.total_usage_by_app) ? raw.total_usage_by_app
      : Array.isArray(raw?.data?.total_usage_by_app) ? raw.data.total_usage_by_app
      : [];
    return {
      ok: true,
      raw: summarize(raw),
      catalogSize: catalog ? { apps: Object.keys(catalog?.apps ?? {}).length, categories: Object.keys(catalog?.categories ?? {}).length, sources: catalog?.sources ?? [] } : null,
      mapped,
      clientSample: list.slice(0, 2),
      totalsSample: totals.slice(0, 5),
    };
  });

  // Force a catalog probe (id → name) and return what each endpoint returned.
  app.get("/api/_debug/dpi-catalog", async () => {
    return unifi.catalogProbe();
  });




  // Collector health for the header banner.
  app.get("/api/collector", async () => {
    const stats = dbStats(db);
    const u = unifi.getStatus();
    const msgWindowMs = 60_000;
    const msgCount = syslogCountSince(db, Date.now() - msgWindowMs);
    return {
      msgsPerSec: Math.round((msgCount / (msgWindowMs / 1000)) * 10) / 10,
      syslogQueueDepth: 0,
      unifiPollMs: 0,
      unifiPollAgeSec: u.lastPollAt ? Math.round((Date.now() - u.lastPollAt) / 1000) : 9999,
      unifiOk: u.lastOk,
      unifiConfigured: u.configured,
      dbSizeBytes: stats.sizeBytes,
      retentionDays: config.get().retention.retentionDays,
      oldestEntryDays: stats.oldestTime ? Math.round((Date.now() - stats.oldestTime) / 86400_000) : 0,
      fts5Indexed: stats.syslogCount,
      abuseQuotaExhausted: abuseQuotaExhausted(),
      abuseQuotaRetryAt: abuseQuota.retryAt,
      abuseQuotaError: abuseQuota.lastError,
      abuseQuotaRemaining: abuseQuota.remaining,
      abuseQuotaLimit: abuseQuota.limit,
      abuseBlockQuotaExhausted: checkBlockQuotaExhausted(),
      abuseBlockQuotaRemaining: abuseBlockQuota.remaining,
    };
  });

  // Parsing health — rolling per-minute counters from the syslog ingester.
  app.get<{ Querystring: { windowMin?: string } }>("/api/parse-health", async (req) => {
    const { parseHealthSnapshot } = await import("../syslog/parse-health.ts");
    const windowMin = Math.max(5, Math.min(120, Number(req.query.windowMin) || 60));
    return parseHealthSnapshot(windowMin * 60_000);
  });

  // ---- logs (always real syslog DB; demo mode handled on client) ----
  app.get<{
    Querystring: { q?: string; host?: string; severity?: string; limit?: string; since?: string; until?: string };
  }>("/api/logs", async (req) => {
    const { q, host, severity, limit, since, until } = req.query;
    return recentSyslog(db, {
      q: q || undefined,
      host: host || undefined,
      severity: severity ? severity.split(",") : undefined,
      limit: limit ? Number(limit) : 500,
      since: since ? Number(since) : undefined,
      until: until ? Number(until) : undefined,
    });
  });


  // ---- firewall ----
  app.get<{
    Querystring: { q?: string; action?: string; mac?: string; limit?: string; since?: string; until?: string; kind?: string };
  }>("/api/firewall", async (req) => {
    const { q, action, mac, limit, since, until, kind } = req.query;
    return recentFirewall(db, {
      q: q || undefined,
      action: action || undefined,
      clientMac: mac || undefined,
      limit: limit ? Number(limit) : 500,
      since: since ? Number(since) : undefined,
      until: until ? Number(until) : undefined,
      kind: kind === "internal" || kind === "firewall" ? kind : undefined,
    });
  });


  // Aggregated time buckets for the firewall "events per minute" chart.
  app.get<{
    Querystring: { since?: string; until?: string; rangeMs?: string; bucketMs?: string; kind?: string };
  }>("/api/firewall/buckets", async (req) => {
    const since = req.query.since ? Number(req.query.since) : Date.now() - 60 * 60_000;
    const until = req.query.until ? Number(req.query.until) : undefined;
    const rangeMs = req.query.rangeMs ? Number(req.query.rangeMs) : undefined;
    const bucketMs = req.query.bucketMs ? Number(req.query.bucketMs) : 60_000;
    const kind = req.query.kind === "internal" || req.query.kind === "firewall" ? req.query.kind : undefined;
    return firewallBuckets(db, { since, until, rangeMs, bucketMs, kind });
  });

  // ---- Internal events (Wi-Fi/CEF/hostapd/STA-tracker/DHCP) --------------
  // Merged view used by the Internal page and the Overview. Supersedes the
  // old firewall_events?kind=internal path, which only ever contained
  // STA-TRACKER rows.
  app.get<{
    Querystring: { since?: string; until?: string; limit?: string; category?: string; q?: string };
  }>("/api/internal/events", async (req) => {
    const { since, until, limit, category, q } = req.query;
    return internalEvents(db, {
      since: since ? Number(since) : undefined,
      until: until ? Number(until) : undefined,
      limit: limit ? Number(limit) : 500,
      category: category || undefined,
      q: q || undefined,
    });
  });

  // Aggregated category buckets for the Internal events chart. This endpoint is
  // intentionally separate from /api/internal/events rows so the chart is
  // controlled only by the global time range, never by the table's Last-N selector.
  app.get<{
    Querystring: { rangeMs?: string; bucketMs?: string; since?: string; until?: string };
  }>("/api/internal/buckets", async (req) => {
    const rangeMs = req.query.rangeMs ? Number(req.query.rangeMs) : undefined;
    const bucketMs = req.query.bucketMs ? Number(req.query.bucketMs) : 60_000;
    const since = req.query.since ? Number(req.query.since) : undefined;
    const until = req.query.until ? Number(req.query.until) : undefined;
    return internalEventBuckets(db, { rangeMs, bucketMs, since, until });
  });

  // Aggregated severity buckets for the Logs "messages per minute" chart.
  // Same pattern as the firewall/internal buckets: driven by global time range.
  app.get<{
    Querystring: { rangeMs?: string; bucketMs?: string };
  }>("/api/syslog/buckets", async (req) => {
    const rangeMs = req.query.rangeMs ? Number(req.query.rangeMs) : 60 * 60_000;
    const bucketMs = req.query.bucketMs ? Number(req.query.bucketMs) : 60_000;
    return syslogBuckets(db, { rangeMs, bucketMs });
  });

  // ---- IP enrichment (GeoIP via ip-api.com; threat via AbuseIPDB if key set) ----
  // Persistent cache in SQLite so restarts do not re-spend API quota.
  // TTLs come from threatIntel.cacheTtlDays (default 30 days).

  const selectIp = db.prepare(
    "SELECT country, cc, city, isp, asn, org, ptr, geo_fetched_at, abuse_score, abuse_reports, abuse_fetched_at FROM ip_enrichment WHERE ip = ?",
  );
  const upsertGeo = db.prepare(`
    INSERT INTO ip_enrichment (ip, country, cc, city, isp, geo_fetched_at, asn, org)
    VALUES (@ip, @country, @cc, @city, @isp, @at, @asn, @org)
    ON CONFLICT(ip) DO UPDATE SET
      country = excluded.country, cc = excluded.cc, city = excluded.city,
      isp = excluded.isp, geo_fetched_at = excluded.geo_fetched_at,
      asn = COALESCE(excluded.asn, ip_enrichment.asn),
      org = COALESCE(excluded.org, ip_enrichment.org)
  `);
  const upsertAbuse = db.prepare(`
    INSERT INTO ip_enrichment (ip, abuse_score, abuse_reports, abuse_fetched_at)
    VALUES (@ip, @score, @reports, @at)
    ON CONFLICT(ip) DO UPDATE SET
      abuse_score = excluded.abuse_score,
      abuse_reports = excluded.abuse_reports,
      abuse_fetched_at = excluded.abuse_fetched_at
  `);

  type IpRow = {
    country: string | null; cc: string | null; city: string | null; isp: string | null;
    asn?: string | null; org?: string | null; ptr?: string | null;
    geo_fetched_at: number | null;
    abuse_score: number | null; abuse_reports: number | null; abuse_fetched_at: number | null;
  };
  type IpInfoEntry = {
    country?: string; cc?: string; city?: string; isp?: string;
    asn?: string; org?: string; ptr?: string;
    abuseScore?: number; abuseReports?: number;
    threatFeeds?: string[];
    known?: { label: string | null; kind: string } | null;
  };
  function rowToEntry(row: IpRow | undefined): IpInfoEntry {
    if (!row) return {};
    return {
      country: row.country ?? undefined,
      cc: row.cc ?? undefined,
      city: row.city ?? undefined,
      isp: row.isp ?? undefined,
      asn: row.asn ?? undefined,
      org: row.org ?? undefined,
      ptr: row.ptr || undefined,
      abuseScore: row.abuse_score ?? undefined,
      abuseReports: row.abuse_reports ?? undefined,
    };
  }

  app.get<{ Querystring: { ips?: string } }>("/api/ipinfo", async (req) => {
    const raw = String(req.query.ips ?? "");
    const ips = Array.from(new Set(
      raw.split(",").map((s) => s.trim()).filter(Boolean),
    )).slice(0, 100);
    const now = Date.now();
    const ti = config.get().threatIntel;
    const ttlMs = Math.max(1, Math.floor(Number(ti.cacheTtlDays) || 30)) * 24 * 60 * 60 * 1000;
    const out: Record<string, IpInfoEntry> = {};
    const needGeo: string[] = [];
    const needAbuseCandidates: string[] = [];
    const known = buildKnownMatcher(db);

    for (const ip of ips) {
      const row = selectIp.get(ip) as IpRow | undefined;
      const knownEntry = known.matchIp(ip);
      out[ip] = {
        ...rowToEntry(row),
        known: knownEntry ? { label: knownEntry.label, kind: knownEntry.kind } : null,
      };
      const geoAt = row?.geo_fetched_at ?? 0;
      const abAt = row?.abuse_fetched_at ?? 0;
      if (now - geoAt > ttlMs) needGeo.push(ip);

      // Local threat-feed match takes precedence over the API. If the IP is
      // in any blocklist we skip the /check call entirely, which protects the
      // AbuseIPDB free-tier quota. The feed hit is reported as `threatFeeds`
      // on its own: it must NOT be written into abuse_score, or the cache
      // would carry a fabricated 100% AbuseIPDB confidence forever.
      const feeds = threatFeeds.lookup(ip);
      if (feeds && feeds.length) {
        out[ip] = { ...out[ip], threatFeeds: feeds };
      }
      if (knownEntry) continue; // known/trusted: never spend quota on it

      if (now - abAt > ttlMs) needAbuseCandidates.push(ip);
    }

    if (needGeo.length) {
      try {
        const r = await fetch(
          "http://ip-api.com/batch?fields=status,country,countryCode,city,isp,org,as,query",
          {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(needGeo.map((q) => ({ query: q }))),
          },
        );
        if (r.ok) {
          const arr = (await r.json()) as Array<Record<string, unknown>>;
          for (const it of arr) {
            const q = it?.query as string | undefined;
            if (!q) continue;
            const entry: IpInfoEntry = {
              country: it.country as string | undefined,
              cc: it.countryCode as string | undefined,
              city: it.city as string | undefined,
              isp: it.isp as string | undefined,
              asn: it.as as string | undefined,
              org: it.org as string | undefined,
            };
            upsertGeo.run({
              ip: q,
              country: entry.country ?? null,
              cc: entry.cc ?? null,
              city: entry.city ?? null,
              isp: entry.isp ?? null,
              asn: entry.asn ?? null,
              org: entry.org ?? null,
              at: now,
            });
            out[q] = { ...out[q], ...entry };
          }
        }
      } catch (err) {
        app.log.warn({ err }, "ip-api lookup failed");
      }
    }

    const tiAfter = config.get().threatIntel;
    const abuseKey =
      tiAfter.abuseIpdbKey ||
      process.env.ABUSEIPDB_KEY ||
      process.env.ABUSEIPDB_API_KEY;

    // When the background enrichment worker is on, interactive lookups are
    // cache-only: the page never spends /check quota (the worker handles it
    // with priority + budget). Manual /check only runs when the worker is off.
    const quotaBlocked = abuseQuotaExhausted();
    const backgroundWorkerOn = !!tiAfter.autoEnrich;
    const needAbuse =
      tiAfter.checkOnMiss !== false && !quotaBlocked && !backgroundWorkerOn
        ? needAbuseCandidates
        : [];
    let abuseFetched = 0;
    if (abuseKey && needAbuse.length) {
      // Hard cap per request to protect the free-tier 1000/day quota.
      const batch = needAbuse.slice(0, 25);
      await Promise.all(batch.map(async (ip) => {
        if (abuseQuotaExhausted()) return;
        try {
          const r = await fetch(
            `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`,
            { headers: { Key: abuseKey, Accept: "application/json" } },
          );
          updateQuotaFromHeaders(abuseQuota, r.headers);
          if (r.status === 429) {
            markRateLimited(
              abuseQuota,
              "AbuseIPDB daily quota exhausted (HTTP 429)",
              r.headers.get("retry-after"),
            );
            return;
          }
          if (!r.ok) {
            // Some plans return 403 when the quota is exceeded — treat as exhaustion too.
            if (r.status === 403) {
              markRateLimited(
                abuseQuota,
                `AbuseIPDB request blocked (HTTP ${r.status})`,
                r.headers.get("retry-after"),
              );
            }
            return;
          }
          const j = (await r.json()) as { data?: { abuseConfidenceScore?: number; totalReports?: number }; errors?: Array<{ detail?: string; status?: number }> };
          if (j.errors && j.errors.length) {
            const detail = j.errors[0]?.detail ?? "AbuseIPDB error";
            if (/quota|limit|exceed/i.test(detail)) markRateLimited(abuseQuota, detail);
            return;
          }
          const score = j.data?.abuseConfidenceScore ?? null;
          const reports = j.data?.totalReports ?? null;
          upsertAbuse.run({ ip, score, reports, at: now });
          abuseFetched += 1;
          out[ip] = {
            ...out[ip],
            abuseScore: score ?? undefined,
            abuseReports: reports ?? undefined,
          };
        } catch {
          /* swallow */
        }
      }));
    }

    return {
      ok: true,
      data: out,
      abuseEnabled: !!abuseKey,
      checkOnMiss: tiAfter.checkOnMiss !== false,
      backgroundEnrichment: backgroundWorkerOn,
      cached: ips.length - needGeo.length,
      geoFetched: needGeo.length,
      abuseFetched,
      abuseQuotaExhausted: abuseQuotaExhausted(),
      abuseQuotaRetryAt: abuseQuota.retryAt,
    };
  });

  // ---- Threat feed management ---------------------------------------------
  app.get("/api/threat-feeds", async () => ({
    ok: true,
    feeds: threatFeeds.status(),
  }));

  app.post("/api/threat-feeds/refresh", async () => {
    const result = await threatFeeds.refreshDue();
    return { ok: true, ...result, feeds: threatFeeds.status() };
  });

  // ---- JSONL firewall-event export status ---------------------------------
  // Read-only view of the exporter: where it writes, what it has written and
  // the current + rotated files on disk. Settings live under /api/settings.
  app.get("/api/export/status", async () => ({
    ok: true,
    ...exporter.status(),
    config: config.get().logExport,
  }));

  // ---- Background IP enrichment worker status -----------------------------
  app.get("/api/enrichment/status", async () => ({
    ok: true,
    ...enrichment.status(),
  }));

  // ---- Firewall analytics (top talkers / ports / rules / new sources) ----
  app.get<{
    Querystring: { rangeMs?: string; since?: string; until?: string };
  }>("/api/analytics", async (req) => {
    const now = Date.now();
    const until = req.query.until ? Number(req.query.until) : now;
    const rangeMs = req.query.rangeMs ? Math.max(60_000, Number(req.query.rangeMs)) : 24 * 60 * 60_000;
    const since = req.query.since ? Number(req.query.since) : until - rangeMs;
    const result = analytics(db, { since, until });
    // Attach cached threat/geo info (no outbound API calls here — the
    // background enrichment worker keeps ip_enrichment warm).
    const selEnrich = db.prepare(
      "SELECT cc, country, abuse_score FROM ip_enrichment WHERE ip = ?",
    );
    const decorate = <T extends { ip: string }>(row: T): T => {
      const e = selEnrich.get(row.ip) as
        | { cc: string | null; country: string | null; abuse_score: number | null }
        | undefined;
      return {
        ...row,
        cc: e?.cc ?? null,
        country: e?.country ?? null,
        abuseScore: e?.abuse_score ?? null,
        feedSources: threatFeeds.lookup(row.ip) ?? [],
      };
    };
    return {
      ok: true,
      ...result,
      topTalkers: result.topTalkers.map(decorate),
      repeatOffenders: result.repeatOffenders.map(decorate),
      newSources: result.newSources.map(decorate),
    };
  });

  app.post<{ Params: { source: string } }>(
    "/api/threat-feeds/refresh/:source",
    async (req, reply) => {
      try {
        const r = await threatFeeds.refreshOne(req.params.source);
        return { ok: true, ...r, feeds: threatFeeds.status() };
      } catch (err) {
        return reply.code(400).send({
          ok: false,
          error: err instanceof Error ? err.message : String(err),
          feeds: threatFeeds.status(),
        });
      }
    },
  );

  // ---- Known / trusted targets (IPs, CIDRs, MACs) -------------------------
  app.get("/api/known", async () => ({ ok: true, entries: listKnown(db) }));

  app.post<{ Body: { kind?: string; value?: string; label?: string; note?: string } }>(
    "/api/known",
    async (req, reply) => {
      const body = req.body ?? {};
      const kind = String(body.kind ?? "") as KnownKind;
      const res = upsertKnown(db, {
        kind,
        value: String(body.value ?? ""),
        label: body.label ?? null,
        note: body.note ?? null,
      });
      if (!res.ok) return reply.code(400).send({ ok: false, error: res.error });
      return { ok: true, entry: res.entry, entries: listKnown(db) };
    },
  );

  app.delete<{ Params: { id: string } }>("/api/known/:id", async (req, reply) => {
    const id = Number(req.params.id);
    if (!Number.isFinite(id)) return reply.code(400).send({ ok: false, error: "invalid id" });
    const removed = removeKnown(db, id);
    return { ok: true, removed, entries: listKnown(db) };
  });

  // ---- Saved firewall hunts (filter presets) ------------------------------
  type HuntRow = { id: number; name: string; query_json: string; created_at: number };
  const parseJson = (s: string): Record<string, unknown> => {
    try { const v = JSON.parse(s); return v && typeof v === "object" ? v : {}; }
    catch { return {}; }
  };
  const hunts = () =>
    (db
      .prepare("SELECT id, name, query_json, created_at FROM saved_hunts ORDER BY created_at DESC, id DESC")
      .all() as HuntRow[]).map((r) => ({
        id: r.id, name: r.name, query: parseJson(r.query_json), createdAt: r.created_at,
      }));

  app.get("/api/hunts", async () => ({ ok: true, hunts: hunts() }));

  app.post<{ Body: { name?: string; query?: Record<string, unknown> } }>("/api/hunts", async (req, reply) => {
    const name = String(req.body?.name ?? "").trim().slice(0, 80);
    const query = req.body?.query && typeof req.body.query === "object" ? req.body.query : null;
    if (!name || !query) return reply.code(400).send({ ok: false, error: "name and query required" });
    const info = db
      .prepare("INSERT INTO saved_hunts (name, query_json, created_at) VALUES (?, ?, ?)")
      .run(name, JSON.stringify(query), Date.now());
    return { ok: true, id: Number(info.lastInsertRowid), hunts: hunts() };
  });

  app.delete<{ Params: { id: string } }>("/api/hunts/:id", async (req) => {
    const id = Number(req.params.id);
    if (Number.isFinite(id)) db.prepare("DELETE FROM saved_hunts WHERE id = ?").run(id);
    return { ok: true, hunts: hunts() };
  });

  // ---- IP drilldown --------------------------------------------------------
  app.get<{ Params: { ip: string } }>("/api/ip/:ip", async (req, reply) => {
    const ip = normalizeKnownValue("ip", decodeURIComponent(req.params.ip));
    if (!ip) return reply.code(400).send({ ok: false, error: "invalid IPv4 address" });
    return { ok: true, ...ipDetail(db, ip, (x) => threatFeeds.lookup(x)) };
  });

  // ---- Allowed traffic to risky external IPs -------------------------------
  app.get<{
    Querystring: { rangeMs?: string; since?: string; until?: string; minScore?: string };
  }>("/api/risky-allowed", async (req) => {
    const now = Date.now();
    const until = req.query.until ? Number(req.query.until) : now;
    const rangeMs = req.query.rangeMs ? Math.max(60_000, Number(req.query.rangeMs)) : 24 * 60 * 60_000;
    const since = req.query.since ? Number(req.query.since) : until - rangeMs;
    const minScore = req.query.minScore != null
      ? Math.min(100, Math.max(0, Number(req.query.minScore) || 0))
      : 40;
    const result = riskyAllowed(db, {
      since, until, feeds: (ip) => threatFeeds.lookup(ip), minScore,
    });
    return { ok: true, window: { since, until }, minScore, ...result };
  });

  // ---- Threat map (country heat map) --------------------------------------
  app.get<{
    Querystring: { rangeMs?: string; since?: string; until?: string };
  }>("/api/map", async (req) => {
    const now = Date.now();
    const until = req.query.until ? Number(req.query.until) : now;
    const rangeMs = req.query.rangeMs ? Math.max(60_000, Number(req.query.rangeMs)) : 24 * 60 * 60_000;
    const since = req.query.since ? Number(req.query.since) : until - rangeMs;
    return { ok: true, window: { since, until }, ...mapCountries(db, { since, until }) };
  });

  // ---- New-device radar ----------------------------------------------------
  app.get<{
    Querystring: { rangeMs?: string; since?: string };
  }>("/api/new-devices", async (req) => {
    const now = Date.now();
    const rangeMs = req.query.rangeMs ? Math.max(60_000, Number(req.query.rangeMs)) : 7 * 24 * 60 * 60_000;
    const since = req.query.since ? Number(req.query.since) : now - rangeMs;
    const devices = newDevices(db, { since, vendor: (mac) => oui?.lookup(mac) ?? null });
    return { ok: true, since, until: now, devices, oui: oui?.status?.() ?? null };
  });

  // ---- Config-change timeline ---------------------------------------------
  app.get<{
    Querystring: { limit?: string; since?: string; until?: string; q?: string };
  }>("/api/changes", async (req) => {
    const changes = configChanges(db, {
      since: req.query.since ? Number(req.query.since) : undefined,
      until: req.query.until ? Number(req.query.until) : undefined,
      limit: req.query.limit ? Number(req.query.limit) : 200,
      q: req.query.q,
    });
    return { ok: true, changes };
  });

  // ---- UniFi firewall policy coverage report -------------------------------
  app.get<{
    Querystring: { force?: string };
  }>("/api/unifi/policies", async (req) => {
    const res = await unifi.firewallPolicies(req.query.force === "1");
    if (!res.ok) {
      return { ok: false, error: res.error ?? "UniFi policies unavailable", policies: [] };
    }
    const hitRows = db
      .prepare(`
        SELECT rule, COUNT(*) AS hits, MAX(time) AS lastSeen
          FROM firewall_events
         WHERE rule IS NOT NULL
           AND (message_type IS NULL OR message_type NOT GLOB 'STA_*')
           AND rule <> 'STA-TRACKER'
         GROUP BY rule
      `)
      .all() as Array<{ rule: string; hits: number; lastSeen: number }>;
    const hitMap = new Map(hitRows.map((r) => [r.rule.toLowerCase(), r]));
    const policies = (res.policies ?? []).map((p) => {
      const h = hitMap.get(p.name.toLowerCase());
      return { ...p, hits: h?.hits ?? 0, lastHitAt: h?.lastSeen ?? null };
    });
    return { ok: true, policies, generatedAt: Date.now() };
  });
}


