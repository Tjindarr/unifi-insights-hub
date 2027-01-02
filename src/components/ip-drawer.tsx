import { useEffect, useState } from "react";
import { ShieldAlert, Globe2, Server, X } from "lucide-react";

import {
  Sheet, SheetContent, SheetHeader, SheetTitle, SheetDescription,
} from "@/components/ui/sheet";
import { apiFetch } from "@/lib/auth";
import { useIpDetail } from "@/lib/live";
import { ccToFlag } from "@/lib/ip-utils";
import { isBlockedAction } from "@/lib/firewall-format";
import { relativeTime } from "@/lib/format";
import { cn } from "@/lib/utils";

export function IpDrawer({ ip, onClose }: { ip: string | null; onClose: () => void }) {
  const { data, refetch, isLoading } = useIpDetail(ip);
  const [saving, setSaving] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  useEffect(() => { setMsg(null); }, [ip]);

  async function markKnown() {
    if (!ip) return;
    setSaving(true); setMsg(null);
    try {
      const r = await apiFetch("/api/known", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ kind: "ip", value: ip, label: "trusted" }),
      });
      if (r.ok) { setMsg("Marked as known"); await refetch(); }
      else setMsg("Failed to mark known");
    } catch { setMsg("Failed to mark known"); }
    finally { setSaving(false); }
  }

  async function removeKnown() {
    const id = data?.known?.id;
    if (!id) return;
    setSaving(true);
    try {
      await apiFetch(`/api/known/${id}`, { method: "DELETE" });
      await refetch();
    } finally { setSaving(false); }
  }

  const open = !!ip;
  const geo = data?.geo;
  const abuse = data?.abuse;
  const score = abuse?.score ?? null;
  const feeds = data?.feedSources ?? [];
  const known = data?.known ?? null;

  return (
    <Sheet open={open} onOpenChange={(o) => !o && onClose()}>
      <SheetContent side="right" className="w-full sm:max-w-xl overflow-y-auto bg-card border-l border-border">
        {ip && (
          <>
            <SheetHeader>
              <SheetTitle className="flex items-center gap-2">
                <Globe2 className="h-4 w-4 text-muted-foreground" />
                <span className="text-base leading-none">{ccToFlag(geo?.cc)}</span>
                <span className="font-mono">{ip}</span>
              </SheetTitle>
              <SheetDescription>
                {[geo?.city, geo?.country].filter(Boolean).join(", ") || "No GeoIP data yet"}
                {geo?.ptr ? ` · ${geo.ptr}` : ""}
              </SheetDescription>
            </SheetHeader>

            <div className="mt-4 flex flex-wrap items-center gap-2 text-xs">
              {known ? (
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded border border-border bg-secondary/40 text-muted-foreground">
                  known{known.label ? ` · ${known.label}` : ""}
                </span>
              ) : null}
              {feeds.map((f) => (
                <span key={f} className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded border border-severity-error/30 bg-severity-error/15 text-severity-error uppercase text-[10px]">
                  <ShieldAlert className="h-3 w-3" /> {f}
                </span>
              ))}
              {score != null && !known ? (
                <span className={cn(
                  "inline-flex items-center gap-1 px-1.5 py-0.5 rounded border uppercase text-[10px]",
                  score >= 75 ? "border-severity-error/30 bg-severity-error/15 text-severity-error"
                    : score >= 40 ? "border-amber-500/30 bg-amber-500/15 text-amber-400"
                      : score >= 10 ? "border-yellow-500/20 bg-yellow-500/10 text-yellow-400"
                        : "border-chart-2/30 bg-chart-2/15 text-chart-2",
                )}>
                  AbuseIPDB {score}%{abuse?.reports != null ? ` · ${abuse.reports} reports` : ""}
                </span>
              ) : null}
              {!known && !feeds.length && score == null ? (
                <span className="text-muted-foreground">no threat data yet</span>
              ) : null}
            </div>

            <div className="mt-4 grid grid-cols-3 gap-2 text-xs">
              <Tile label="Events" value={(data?.stats.events ?? 0).toLocaleString()} />
              <Tile label="Blocked" value={(data?.stats.blocked ?? 0).toLocaleString()} />
              <Tile label="Allowed" value={(data?.stats.allowed ?? 0).toLocaleString()} />
              <Tile label="First seen" value={data?.stats.firstSeen ? relativeTime(data.stats.firstSeen) : "—"} />
              <Tile label="Last seen" value={data?.stats.lastSeen ? relativeTime(data.stats.lastSeen) : "—"} />
              <Tile label="Dst ports" value={data?.stats.distinctPorts ?? 0} />
            </div>

            <Section title="Network identity">
              <dl className="grid grid-cols-[90px_1fr] gap-y-1 text-xs">
                <dt className="text-muted-foreground">ASN</dt>
                <dd className="font-mono break-words">{geo?.asn ?? "—"}</dd>
                <dt className="text-muted-foreground">Organisation</dt>
                <dd>{geo?.org ?? geo?.isp ?? "—"}</dd>
                <dt className="text-muted-foreground">ISP</dt>
                <dd>{geo?.isp ?? "—"}</dd>
                <dt className="text-muted-foreground">Reverse DNS</dt>
                <dd className="font-mono break-words">{geo?.ptr || "—"}</dd>
                <dt className="text-muted-foreground">AbuseIPDB</dt>
                <dd>
                  {abuse?.fetchedAt
                    ? `${score ?? 0}% · ${abuse.reports ?? 0} reports · checked ${relativeTime(abuse.fetchedAt)}`
                    : "not checked yet"}
                </dd>
              </dl>
            </Section>

            {(data?.topPorts.length ?? 0) > 0 && (
              <Section title="Top destination ports">
                <div className="flex flex-wrap gap-1.5">
                  {data!.topPorts.map((p) => (
                    <span key={`${p.port}/${p.proto}`} className="px-2 py-0.5 rounded border border-border bg-background/40 text-[11px] font-mono">
                      {p.port}/{p.proto || "?"} · {p.hits}
                    </span>
                  ))}
                </div>
              </Section>
            )}

            <Section title={`Recent events (${data?.recentEvents.length ?? 0})`}>
              {isLoading ? (
                <p className="text-xs text-muted-foreground">Loading…</p>
              ) : (data?.recentEvents.length ?? 0) === 0 ? (
                <p className="text-xs text-muted-foreground">No firewall events for this IP.</p>
              ) : (
                <ul className="divide-y divide-border">
                  {data!.recentEvents.map((e) => (
                    <li key={e.id} className="py-1.5 text-xs flex items-center gap-2 min-w-0">
                      <span className={cn(
                        "px-1.5 py-0.5 rounded text-[10px] uppercase font-medium shrink-0",
                        isBlockedAction(e.action ?? undefined) ? "bg-severity-error/15 text-severity-error" : "bg-chart-2/15 text-chart-2",
                      )}>{e.action ?? "—"}</span>
                      <span className="font-mono truncate max-w-[120px]">{e.rule ?? "—"}</span>
                      <span className="text-muted-foreground truncate flex-1">
                        {e.srcIp}:{e.srcPort ?? "?"} → {e.dstIp ?? "?"}{e.dstPort != null ? `:${e.dstPort}` : ""}
                        {e.proto ? ` · ${e.proto}` : ""}
                      </span>
                      <span className="text-muted-foreground tabular-nums shrink-0">{relativeTime(e.time)}</span>
                    </li>
                  ))}
                </ul>
              )}
            </Section>

            <div className="mt-5 flex items-center gap-2">
              {known ? (
                <button onClick={removeKnown} disabled={saving}
                  className="px-2.5 py-1.5 rounded-md border border-border text-xs text-muted-foreground hover:bg-secondary/60 disabled:opacity-50">
                  Remove from known
                </button>
              ) : (
                <button onClick={markKnown} disabled={saving}
                  className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-md border border-border text-xs bg-primary/10 hover:bg-primary/20 disabled:opacity-50">
                  <Server className="h-3.5 w-3.5" /> Mark as known / trusted
                </button>
              )}
              {msg && <span className="text-[11px] text-muted-foreground">{msg}</span>}
            </div>

            <button onClick={onClose} className="absolute top-3 right-3 p-1 text-muted-foreground hover:text-foreground">
              <X className="h-4 w-4" />
            </button>
          </>
        )}
      </SheetContent>
    </Sheet>
  );
}

function Tile({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="rounded-md border border-border bg-background/30 p-2">
      <div className="text-[10px] uppercase tracking-wider text-muted-foreground">{label}</div>
      <div className="text-sm font-medium mt-0.5 truncate">{value}</div>
    </div>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="mt-5">
      <div className="text-[10px] uppercase tracking-wider text-muted-foreground mb-2">{title}</div>
      {children}
    </div>
  );
}
