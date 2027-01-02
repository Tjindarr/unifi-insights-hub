import { createFileRoute } from "@tanstack/react-router";
import { useMemo, useState } from "react";
import { AlertTriangle, RefreshCw, ShieldCheck } from "lucide-react";

import { PageHeader, StatTile } from "@/components/app-shell";
import { DemoBadge } from "@/components/demo-badge";
import { useUnifiPolicies } from "@/lib/live";
import { apiFetch } from "@/lib/auth";
import { formatDateTime } from "@/lib/format";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/_authenticated/policies")({
  head: () => ({ meta: [{ title: "Firewall policies — UniFi Dashboard" }] }),
  component: PoliciesPage,
});

type Filter = "all" | "allow-nolog" | "nolog" | "unused";

function PoliciesPage() {
  const { data, isLive } = useUnifiPolicies();
  const [filter, setFilter] = useState<Filter>("all");
  const [refreshing, setRefreshing] = useState(false);
  const [refreshError, setRefreshError] = useState<string | null>(null);

  const policies = data.policies;
  const stats = useMemo(() => {
    const allow = policies.filter((p) => p.action.toUpperCase() === "ALLOW" && p.enabled);
    return {
      total: policies.length,
      enabled: policies.filter((p) => p.enabled).length,
      allow: allow.length,
      allowNoLog: allow.filter((p) => !p.loggingEnabled).length,
      unused: policies.filter((p) => p.enabled && p.hits === 0).length,
      logged: policies.filter((p) => p.loggingEnabled).length,
    };
  }, [policies]);

  const filtered = useMemo(() => {
    let list = policies;
    if (filter === "allow-nolog") list = list.filter((p) => p.action.toUpperCase() === "ALLOW" && p.enabled && !p.loggingEnabled);
    if (filter === "nolog") list = list.filter((p) => !p.loggingEnabled);
    if (filter === "unused") list = list.filter((p) => p.enabled && p.hits === 0);
    return [...list].sort((a, b) => {
      if (filter === "all") {
        const al = Number(a.action.toUpperCase() === "ALLOW" && a.enabled && !a.loggingEnabled);
        const bl = Number(b.action.toUpperCase() === "ALLOW" && b.enabled && !b.loggingEnabled);
        if (al !== bl) return bl - al;
        if (a.hits !== b.hits) return b.hits - a.hits;
      }
      return a.name.localeCompare(b.name);
    });
  }, [policies, filter]);

  async function refresh() {
    setRefreshing(true); setRefreshError(null);
    try {
      const r = await apiFetch("/api/unifi/policies?force=1");
      const j = await r.json() as { ok?: boolean; error?: string };
      if (!j.ok) setRefreshError(j.error ?? "Refresh failed");
      else window.location.reload();
    } catch (err) {
      setRefreshError(err instanceof Error ? err.message : String(err));
    } finally { setRefreshing(false); }
  }

  return (
    <div>
      <PageHeader
        title="Firewall policies"
        description="UniFi Network firewall policy inventory (read-only via integration API) with per-rule firewall-log hit counts — shows which ALLOW policies are not logging"
        actions={<DemoBadge isLive={isLive} />}
      />
      <div className="p-6 space-y-5">
        {!data.ok && (
          <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-4 text-xs flex items-start gap-2">
            <AlertTriangle className="h-4 w-4 text-amber-400 shrink-0 mt-0.5" />
            <div className="space-y-1">
              <div className="font-medium text-amber-300">UniFi firewall policies unavailable</div>
              <div className="text-muted-foreground break-words">{data.error ?? "Unknown error"}</div>
              <div className="text-muted-foreground">
                Add a UniFi local API key in Settings → UniFi Controller → API key (read-only integration endpoint), then reload this page.
              </div>
            </div>
          </div>
        )}
        {refreshError && <div className="text-xs text-severity-error">{refreshError}</div>}

        <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
          <StatTile label="Policies" value={stats.total.toLocaleString()} sub={`${stats.enabled} enabled`} />
          <StatTile label="Enabled ALLOW" value={stats.allow.toLocaleString()} />
          <StatTile label="ALLOW without logging" value={stats.allowNoLog.toLocaleString()} accent={stats.allowNoLog > 0 ? "warn" : undefined} />
          <StatTile label="Logging enabled" value={stats.logged.toLocaleString()} />
          <StatTile label="Enabled but unused" value={stats.unused.toLocaleString()} sub="no hits in retained logs" />
        </div>

        {stats.allowNoLog > 0 && data.ok && (
          <div className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-300 flex items-center gap-2">
            <ShieldCheck className="h-4 w-4 shrink-0" />
            {stats.allowNoLog} enabled ALLOW polic{stats.allowNoLog === 1 ? "y has" : "ies have"} logging switched off — you cannot see what your LAN is allowed to reach. Enable logging per policy in the UniFi Network app; it is a controller-side change.
          </div>
        )}

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={filter}
            onChange={(e) => setFilter(e.target.value as Filter)}
            className="h-8 rounded-md border border-border bg-card px-2 text-xs"
          >
            <option value="all">All policies</option>
            <option value="allow-nolog">Enabled ALLOW without logging</option>
            <option value="nolog">Any logging disabled</option>
            <option value="unused">Enabled but unused</option>
          </select>
          <span className="text-[11px] text-muted-foreground">{filtered.length} shown</span>
          <button
            onClick={refresh}
            disabled={refreshing}
            className="ml-auto inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md border border-border text-xs hover:bg-secondary/60 disabled:opacity-50"
          >
            <RefreshCw className={cn("h-3.5 w-3.5", refreshing && "animate-spin")} /> Refresh from controller
          </button>
        </div>

        {filtered.length === 0 ? (
          <div className="rounded-lg border border-border bg-card p-8 text-center text-xs text-muted-foreground">
            {policies.length === 0 ? "No policies returned." : "No policies match this filter."}
          </div>
        ) : (
          <div className="rounded-lg border border-border bg-card overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-border text-[10px] uppercase tracking-wider text-muted-foreground">
                    <th className="text-left font-medium px-4 py-2">Policy</th>
                    <th className="text-left font-medium px-3 py-2">Action</th>
                    <th className="text-left font-medium px-3 py-2">Enabled</th>
                    <th className="text-left font-medium px-3 py-2">Logging</th>
                    <th className="text-right font-medium px-3 py-2">Hits</th>
                    <th className="text-left font-medium px-4 py-2">Last hit</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {filtered.map((p) => {
                    const isAllow = p.action.toUpperCase() === "ALLOW";
                    const missingLog = isAllow && p.enabled && !p.loggingEnabled;
                    return (
                      <tr key={p.id ?? p.name} className={cn(missingLog && "bg-amber-500/5", !p.enabled && "opacity-60")}>
                        <td className="px-4 py-2.5">
                          <div className="font-medium">{p.name}</div>
                          {p.predefined && <span className="text-[10px] text-muted-foreground">predefined</span>}
                        </td>
                        <td className="px-3 py-2.5">
                          <span className={cn(
                            "px-1.5 py-0.5 rounded text-[10px] uppercase font-medium",
                            isAllow ? "bg-chart-2/15 text-chart-2" : "bg-severity-error/15 text-severity-error",
                          )}>
                            {p.action || "—"}
                          </span>
                        </td>
                        <td className="px-3 py-2.5">{p.enabled ? "yes" : "no"}</td>
                        <td className="px-3 py-2.5">
                          {p.loggingEnabled ? (
                            <span className="text-chart-2">on</span>
                          ) : (
                            <span className={missingLog ? "text-amber-400 font-medium" : "text-muted-foreground"}>off</span>
                          )}
                        </td>
                        <td className="px-3 py-2.5 text-right font-mono">{p.hits.toLocaleString()}</td>
                        <td className="px-4 py-2.5 text-muted-foreground">
                          {p.lastHitAt ? formatDateTime(p.lastHitAt) : "—"}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        )}
        {data.generatedAt && (
          <p className="text-[10px] text-muted-foreground">
            Snapshot generated {formatDateTime(data.generatedAt)} · policy metadata cached 5 minutes · hit counts from retained firewall logs
          </p>
        )}
      </div>
    </div>
  );
}
