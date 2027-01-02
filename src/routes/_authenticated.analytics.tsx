import { createFileRoute } from "@tanstack/react-router";
import { useState } from "react";
import { ShieldAlert, Terminal } from "lucide-react";

import { PageHeader, StatTile } from "@/components/app-shell";
import { DemoBadge } from "@/components/demo-badge";
import { IpDrawer } from "@/components/ip-drawer";
import {
  useAnalytics,
  useRiskyAllowed,
  type AnalyticsSourceRow,
} from "@/lib/live";
import { useUI } from "@/lib/ui-store";
import { ccToFlag } from "@/lib/ip-utils";
import { isBlockedAction } from "@/lib/firewall-format";
import { formatDateTime, relativeTime } from "@/lib/format";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/_authenticated/analytics")({
  head: () => ({ meta: [{ title: "Analytics — UniFi Dashboard" }] }),
  component: AnalyticsPage,
});

const PORT_NAMES: Record<number, string> = {
  21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
  110: "POP3", 123: "NTP", 143: "IMAP", 161: "SNMP", 389: "LDAP", 443: "HTTPS",
  445: "SMB", 465: "SMTPS", 587: "SMTP", 993: "IMAPS", 995: "POP3S",
  1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 6379: "Redis",
  8080: "HTTP-alt", 8443: "HTTPS-alt", 27017: "MongoDB",
};

function portLabel(port: number): string {
  const name = PORT_NAMES[port];
  return name ? `${port} · ${name}` : String(port);
}

function threatBadge(row: { abuseScore?: number | null; feedSources?: string[] }) {
  const feeds = row.feedSources ?? [];
  const score = row.abuseScore;
  if (!feeds.length && score == null) return <span className="text-[10px] text-muted-foreground">no threat data</span>;
  const level = feeds.length ? "high" : score! >= 75 ? "high" : score! >= 40 ? "medium" : score! >= 10 ? "low" : "clean";
  const style =
    level === "high"
      ? "bg-severity-error/15 text-severity-error border-severity-error/30"
      : level === "medium"
        ? "bg-amber-500/15 text-amber-400 border-amber-500/30"
        : level === "low"
          ? "bg-yellow-500/10 text-yellow-400 border-yellow-500/20"
          : "bg-chart-2/15 text-chart-2 border-chart-2/30";
  const label = feeds.length ? `blocklist · ${feeds.join(", ")}` : `${level} · ${score}%`;
  return (
    <span
      className={cn("inline-flex items-center gap-1 px-1.5 py-0.5 rounded border text-[10px] uppercase tracking-wider font-medium", style)}
      title={feeds.length ? `Local blocklist: ${feeds.join(", ")}` : `AbuseIPDB ${score}% confidence`}
    >
      <ShieldAlert className="h-3 w-3" /> {label}
    </span>
  );
}

function SourceIdentity({
  row,
  onOpen,
}: {
  row: Pick<AnalyticsSourceRow, "ip" | "cc" | "country">;
  onOpen?: (ip: string) => void;
}) {
  return (
    <span className="inline-flex items-center gap-1.5 min-w-0">
      <span className="text-base leading-none">{ccToFlag(row.cc ?? undefined)}</span>
      <span
        className={cn("font-mono", onOpen && "cursor-pointer hover:underline hover:text-primary")}
        onClick={() => onOpen?.(row.ip)}
        title={onOpen ? "Open IP drilldown" : undefined}
      >{row.ip}</span>
      {row.country && <span className="text-muted-foreground truncate">{row.country}</span>}
    </span>
  );
}

function Card({ title, subtitle, children }: { title: string; subtitle?: string; children: React.ReactNode }) {
  return (
    <section className="rounded-lg border border-border bg-card overflow-hidden">
      <div className="px-4 pt-3 pb-2 border-b border-border flex items-center justify-between gap-2">
        <h2 className="text-xs uppercase tracking-wider text-muted-foreground">{title}</h2>
        {subtitle && <span className="text-[10px] text-muted-foreground">{subtitle}</span>}
      </div>
      {children}
    </section>
  );
}

function EmptyRow({ label }: { label: string }) {
  return <div className="px-4 py-8 text-center text-xs text-muted-foreground">{label}</div>;
}

function Delta({ current, previous }: { current: number; previous?: number }) {
  if (previous == null) return null;
  const diff = current - previous;
  if (previous === 0 && current === 0) return <span className="text-muted-foreground">±0 vs prev</span>;
  const pct = previous > 0 ? Math.round((diff / previous) * 100) : null;
  const cls = diff > 0 ? "text-severity-error" : diff < 0 ? "text-chart-2" : "text-muted-foreground";
  return (
    <span className={cls}>
      {diff > 0 ? "▲" : diff < 0 ? "▼" : "–"} {pct == null ? "new" : `${Math.abs(pct)}%`} vs prev
    </span>
  );
}

function AnalyticsPage() {
  const { range } = useUI();
  const { data: a, isLive } = useAnalytics(range);
  const { data: risky } = useRiskyAllowed(range);
  const [ipDrawer, setIpDrawer] = useState<string | null>(null);

  const windowLabel = a.window.since
    ? `${formatDateTime(a.window.since)} → ${formatDateTime(a.window.until)}`
    : "—";
  const prev = a.previous;

  return (
    <div>
      <PageHeader
        title="Analytics"
        description={`Firewall traffic breakdown over the selected window (${range}) · ${windowLabel}`}
        actions={<DemoBadge isLive={isLive} />}
      />

      <div className="p-6 space-y-6">
        {/* Totals + week-over-week deltas */}
        <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
          <StatTile
            label="Firewall events"
            value={a.totals.events.toLocaleString()}
            sub={<Delta current={a.totals.events} previous={prev?.events} />}
          />
          <StatTile
            label="Blocked"
            value={a.totals.blocked.toLocaleString()}
            sub={<Delta current={a.totals.blocked} previous={prev?.blocked} />}
          />
          <StatTile label="External sources" value={a.totals.externalSources.toLocaleString()} />
          <StatTile label="New sources (24h)" value={a.totals.newSources.toLocaleString()} />
          <StatTile label="Distinct dst ports" value={a.totals.distinctPorts.toLocaleString()} />
        </div>

        <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
          {/* Top external sources */}
          <Card title="Top external sources" subtitle="most blocked/logged hits">
            {a.topTalkers.length === 0 ? (
              <EmptyRow label="No external sources in this window" />
            ) : (
              <ul className="divide-y divide-border">
                {a.topTalkers.slice(0, 12).map((r) => (
                  <li key={r.ip} className="px-4 py-2.5 text-xs flex items-center gap-3 min-w-0">
                    <div className="min-w-0 flex-1">
                      <SourceIdentity row={r} onOpen={setIpDrawer} />
                      <div className="mt-1 flex flex-wrap items-center gap-2">
                        {threatBadge(r)}
                        <span className="text-[10px] text-muted-foreground">
                          {r.distinctPorts} port{r.distinctPorts === 1 ? "" : "s"} · {r.distinctDays} day{r.distinctDays === 1 ? "" : "s"} · last {relativeTime(r.lastSeen)}
                        </span>
                      </div>
                    </div>
                    <div className="text-right shrink-0">
                      <div className="font-mono text-sm">{r.hits.toLocaleString()}</div>
                      <div className="text-[10px] text-severity-error">{r.blocked.toLocaleString()} blocked</div>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </Card>

          {/* Repeat offenders */}
          <Card title="Repeat offenders" subtitle="same source, many ports / days">
            {a.repeatOffenders.length === 0 ? (
              <EmptyRow label="No repeat offenders" />
            ) : (
              <ul className="divide-y divide-border">
                {a.repeatOffenders.slice(0, 12).map((r) => (
                  <li key={r.ip} className="px-4 py-2.5 text-xs flex items-center gap-3 min-w-0">
                    <div className="min-w-0 flex-1">
                      <SourceIdentity row={r} onOpen={setIpDrawer} />
                      <div className="mt-1 flex flex-wrap items-center gap-2">
                        {threatBadge(r)}
                        <span className="text-[10px] text-muted-foreground">
                          first seen {relativeTime(r.firstSeen)} · last {relativeTime(r.lastSeen)}
                        </span>
                      </div>
                    </div>
                    <div className="text-right shrink-0">
                      <div className="font-mono text-sm">{r.hits.toLocaleString()} hits</div>
                      <div className="text-[10px] text-muted-foreground">
                        {r.distinctPorts} ports · {r.distinctDays} days · {r.blocked} blocked
                      </div>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </Card>

          {/* New external sources (24h) */}
          <Card title="New external sources (24 h)" subtitle="first ever appearance in the DB">
            {a.newSources.length === 0 ? (
              <EmptyRow label="No new external sources in the last 24 h" />
            ) : (
              <ul className="divide-y divide-border">
                {a.newSources.slice(0, 12).map((r) => (
                  <li key={r.ip} className="px-4 py-2.5 text-xs flex items-center gap-3 min-w-0">
                    <div className="min-w-0 flex-1">
                      <SourceIdentity row={r} onOpen={setIpDrawer} />
                      <div className="mt-1 flex flex-wrap items-center gap-2">
                        {threatBadge(r)}
                        <span className="text-[10px] text-muted-foreground">first seen {relativeTime(r.firstSeen)}</span>
                      </div>
                    </div>
                    <div className="text-right shrink-0">
                      <div className="font-mono text-sm">{r.hits.toLocaleString()}</div>
                      <div className="text-[10px] text-muted-foreground">hits</div>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </Card>

          {/* New countries (week-over-week) */}
          <Card title="New countries" subtitle="vs previous equal-length period">
            {(a.newCountries?.length ?? 0) === 0 ? (
              <EmptyRow label="No new source countries compared with the previous period" />
            ) : (
              <ul className="divide-y divide-border">
                {a.newCountries!.slice(0, 12).map((c) => (
                  <li key={c.cc} className="px-4 py-2 text-xs flex items-center gap-3">
                    <span className="text-base leading-none">{ccToFlag(c.cc)}</span>
                    <span className="font-mono">{c.cc}</span>
                    <span className="flex-1 truncate text-muted-foreground">{c.country ?? "—"}</span>
                    <span className="font-mono">{c.hits.toLocaleString()} hits</span>
                  </li>
                ))}
              </ul>
            )}
          </Card>

          {/* Top destination ports */}
          <Card title="Top destination ports" subtitle="all firewall rows in window">
            {a.topPorts.length === 0 ? (
              <EmptyRow label="No port data in window" />
            ) : (
              <ul className="divide-y divide-border">
                {a.topPorts.slice(0, 12).map((p) => (
                  <li key={`${p.port}-${p.proto}`} className="px-4 py-2 text-xs flex items-center gap-3">
                    <Terminal className="h-3.5 w-3.5 text-muted-foreground shrink-0" />
                    <span className="font-mono flex-1 truncate">{portLabel(p.port)}</span>
                    <span className="text-[10px] uppercase text-muted-foreground w-10">{p.proto || "—"}</span>
                    <span className="text-[10px] text-muted-foreground w-20 text-right">{p.distinctSources} src</span>
                    {p.prevHits != null && (
                      <span className={cn(
                        "text-[10px] w-14 text-right",
                        (p.prevHits ?? 0) === 0 ? "text-severity-error" : p.hits > p.prevHits ? "text-severity-error" : p.hits < p.prevHits ? "text-chart-2" : "text-muted-foreground",
                      )}>
                        {(p.prevHits ?? 0) === 0 ? "new" : `${p.hits > p.prevHits ? "+" : ""}${Math.round(((p.hits - p.prevHits!) / p.prevHits!) * 100)}%`}
                      </span>
                    )}
                    <span className="font-mono w-12 text-right">{p.hits.toLocaleString()}</span>
                  </li>
                ))}
              </ul>
            )}
          </Card>

          {/* Top firewall rules */}
          <Card title="Per-rule hit counts" subtitle="rule + action">
            {a.topRules.length === 0 ? (
              <EmptyRow label="No rule hits in window" />
            ) : (
              <ul className="divide-y divide-border">
                {a.topRules.slice(0, 12).map((r) => (
                  <li key={`${r.rule}-${r.action}`} className="px-4 py-2 text-xs flex items-center gap-3 min-w-0">
                    <span
                      className={cn(
                        "px-1.5 py-0.5 rounded text-[10px] uppercase tracking-wider font-medium shrink-0",
                        isBlockedAction(r.action)
                          ? "bg-severity-error/15 text-severity-error"
                          : "bg-chart-2/15 text-chart-2",
                      )}
                    >
                      {r.action || "—"}
                    </span>
                    <span className="flex-1 truncate">{r.rule}</span>
                    <span className="text-[10px] text-muted-foreground shrink-0">last {relativeTime(r.lastSeen)}</span>
                    <span className="font-mono w-12 text-right">{r.hits.toLocaleString()}</span>
                  </li>
                ))}
              </ul>
            )}
          </Card>
        </div>

        {/* Allowed traffic to risky external IPs */}
        <Card
          title="Allowed traffic to risky external IPs"
          subtitle={`ALLOW events reaching blocklisted or AbuseIPDB ≥${risky.minScore}% destinations · known IPs excluded`}
        >
          {risky.totalAllowEvents === 0 ? (
            <EmptyRow label="No ALLOW firewall events in this window — enable logging on your UniFi ALLOW firewall policies to populate this view." />
          ) : risky.rows.length === 0 ? (
            <EmptyRow label={`No allowed connections to risky external IPs (${risky.totalAllowEvents.toLocaleString()} allow events checked).`} />
          ) : (
            <ul className="divide-y divide-border">
              {risky.rows.map((r) => (
                <li key={r.ip} className="px-4 py-2.5 text-xs flex items-center gap-3 min-w-0">
                  <div className="min-w-0 flex-1">
                    <SourceIdentity row={r} onOpen={setIpDrawer} />
                    <div className="mt-1 flex flex-wrap items-center gap-2">
                      {threatBadge(r)}
                      {r.org && <span className="text-[10px] text-muted-foreground truncate max-w-[240px]">{r.org}</span>}
                      <span className="text-[10px] text-muted-foreground">
                        ports {r.ports.join(", ") || "—"} · {r.protos.join("/") || "—"} · last {relativeTime(r.lastSeen)}
                      </span>
                    </div>
                  </div>
                  <div className="text-right shrink-0">
                    <div className="font-mono text-sm">{r.hits.toLocaleString()}</div>
                    <div className="text-[10px] text-muted-foreground">allowed</div>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>
      <IpDrawer ip={ipDrawer} onClose={() => setIpDrawer(null)} />
    </div>
  );
}
