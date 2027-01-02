import { createFileRoute } from "@tanstack/react-router";
import { useMemo, useState } from "react";

import { PageHeader, StatTile } from "@/components/app-shell";
import { DemoBadge } from "@/components/demo-badge";
import { useThreatMap, type MapCountry } from "@/lib/live";
import { useUI } from "@/lib/ui-store";
import { ccToFlag } from "@/lib/ip-utils";
import { formatDateTime } from "@/lib/format";
import worldMap from "@/assets/world-map.json";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/_authenticated/map")({
  head: () => ({ meta: [{ title: "Threat map — UniFi Dashboard" }] }),
  component: ThreatMapPage,
});

type WorldMap = { viewBox: string; locations: Array<{ id: string; name: string; d: string }> };

function shade(total: number, max: number): number {
  if (max <= 0 || total <= 0) return 0;
  return 0.22 + 0.78 * Math.min(1, Math.sqrt(total / max));
}

function ThreatMapPage() {
  const { range } = useUI();
  const { data, isLive } = useThreatMap(range);
  const [mode, setMode] = useState<"both" | "blocked" | "allowed">("both");
  const map = worldMap as WorldMap;

  const byId = useMemo(() => {
    const m = new Map<string, MapCountry>();
    for (const c of data.countries) m.set(c.cc.toLowerCase(), c);
    return m;
  }, [data.countries]);

  const max = useMemo(() => {
    let x = 0;
    for (const c of data.countries) {
      const v = mode === "blocked" ? c.blocked : mode === "allowed" ? c.allowed : c.total;
      if (v > x) x = v;
    }
    return x;
  }, [data.countries, mode]);

  const top = useMemo(() => {
    return [...data.countries]
      .filter((c) => (mode === "blocked" ? c.blocked > 0 : mode === "allowed" ? c.allowed > 0 : c.total > 0))
      .sort((a, b) => {
        const av = mode === "blocked" ? a.blocked : mode === "allowed" ? a.allowed : a.total;
        const bv = mode === "blocked" ? b.blocked : mode === "allowed" ? b.allowed : b.total;
        return bv - av;
      })
      .slice(0, 25);
  }, [data.countries, mode]);

  const windowLabel = data.window.since
    ? `${formatDateTime(data.window.since)} → ${formatDateTime(data.window.until)}`
    : "—";

  return (
    <div>
      <PageHeader
        title="Threat map"
        description={`Blocked and allowed external firewall traffic by country (${range}) · ${windowLabel}`}
        actions={<DemoBadge isLive={isLive} />}
      />
      <div className="p-6 space-y-6">
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
          <StatTile label="Countries seen" value={data.countries.length.toLocaleString()} />
          <StatTile label="Blocked events" value={data.blockedTotal.toLocaleString()} />
          <StatTile label="Allowed events" value={data.allowedTotal.toLocaleString()} />
          <StatTile
            label="Top country"
            value={data.countries[0] ? `${ccToFlag(data.countries[0].cc)} ${data.countries[0].cc}` : "—"}
            sub={data.countries[0]?.country ?? undefined}
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {(["both", "blocked", "allowed"] as const).map((m) => (
            <button
              key={m}
              onClick={() => setMode(m)}
              className={cn(
                "px-3 py-1.5 rounded-md border text-xs capitalize",
                mode === m
                  ? "border-primary/40 bg-primary/15 text-primary"
                  : "border-border text-muted-foreground hover:bg-secondary/60",
              )}
            >
              {m === "both" ? "All activity" : m === "blocked" ? "Blocked" : "Allowed"}
            </button>
          ))}
          <span className="ml-auto text-[11px] text-muted-foreground">
            Map data: CC0 public domain.
          </span>
        </div>

        <div className="grid grid-cols-1 xl:grid-cols-[1fr_340px] gap-6">
          <div className="rounded-lg border border-border bg-card p-4">
            <svg viewBox={map.viewBox} className="w-full h-auto max-h-[560px]" role="img" aria-label="World threat map">
              {map.locations.map((loc) => {
                const c = byId.get(loc.id);
                const val = !c ? 0 : mode === "blocked" ? c.blocked : mode === "allowed" ? c.allowed : c.total;
                const alpha = shade(val, max);
                const fill = val <= 0
                  ? "rgba(110,118,129,0.22)"
                  : mode === "blocked"
                    ? `rgba(239, 68, 68, ${alpha})`
                    : mode === "allowed"
                      ? `rgba(34, 197, 94, ${alpha})`
                      : (c!.blocked >= c!.allowed
                        ? `rgba(239, 68, 68, ${alpha})`
                        : `rgba(34, 197, 94, ${alpha})`);
                return (
                  <path
                    key={loc.id}
                    d={loc.d}
                    fill={fill}
                    stroke="hsl(var(--card))"
                    strokeWidth={0.6}
                    className="transition-colors duration-150 hover:opacity-80"
                  >
                    <title>
                      {c
                        ? `${c.country ?? loc.name}: ${c.blocked.toLocaleString()} blocked · ${c.allowed.toLocaleString()} allowed`
                        : loc.name}
                    </title>
                  </path>
                );
              })}
            </svg>
            <div className="mt-3 flex items-center gap-4 text-[10px] text-muted-foreground">
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2.5 w-4 rounded-sm bg-[rgba(239,68,68,0.75)]" /> blocked-dominant
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2.5 w-4 rounded-sm bg-[rgba(34,197,94,0.75)]" /> allowed-dominant
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2.5 w-4 rounded-sm bg-[rgba(110,118,129,0.35)]" /> no activity
              </span>
              <span className="ml-auto">Known/trusted IPs excluded · shade = activity volume</span>
            </div>
          </div>

          <div className="rounded-lg border border-border bg-card overflow-hidden self-start">
            <div className="px-4 pt-3 pb-2 border-b border-border">
              <h2 className="text-xs uppercase tracking-wider text-muted-foreground">Top countries</h2>
            </div>
            {top.length === 0 ? (
              <div className="px-4 py-8 text-center text-xs text-muted-foreground">
                No geolocated activity in this window yet.
              </div>
            ) : (
              <ul className="divide-y divide-border">
                {top.map((c) => (
                  <li key={c.cc} className="px-4 py-2 text-xs flex items-center gap-2.5">
                    <span className="text-base leading-none">{ccToFlag(c.cc)}</span>
                    <span className="font-mono w-7">{c.cc}</span>
                    <span className="flex-1 truncate text-muted-foreground">{c.country ?? "—"}</span>
                    <span className="font-mono text-severity-error w-16 text-right">{c.blocked.toLocaleString()}</span>
                    <span className="font-mono text-chart-2 w-16 text-right">{c.allowed.toLocaleString()}</span>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
