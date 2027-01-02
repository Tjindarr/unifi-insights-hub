import { createFileRoute } from "@tanstack/react-router";
import { useState } from "react";
import { Search, Settings2 } from "lucide-react";

import { PageHeader } from "@/components/app-shell";
import { DemoBadge } from "@/components/demo-badge";
import { Input } from "@/components/ui/input";
import { useConfigChanges } from "@/lib/live";
import { formatDateTime, relativeTime } from "@/lib/format";

export const Route = createFileRoute("/_authenticated/changes")({
  head: () => ({ meta: [{ title: "Config changes — UniFi Dashboard" }] }),
  component: ConfigChangesPage,
});

function ConfigChangesPage() {
  const [q, setQ] = useState("");
  const { data: changes, isLive } = useConfigChanges(q);

  return (
    <div>
      <PageHeader
        title="Config changes"
        description="UniFi Network configuration change events received over syslog (config_modified) — who changed what and when"
        actions={<DemoBadge isLive={isLive} />}
      />
      <div className="p-6 space-y-4">
        <div className="relative max-w-md">
          <Search className="absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-muted-foreground" />
          <Input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Filter by actor or change text…"
            className="pl-8 h-8 text-xs"
          />
        </div>

        {changes.length === 0 ? (
          <div className="rounded-lg border border-border bg-card p-8 text-center text-xs text-muted-foreground">
            {q.trim()
              ? "No configuration changes match this filter."
              : "No configuration changes recorded yet. UniFi sends config_modified audit events when settings are changed in the Network app."}
          </div>
        ) : (
          <ol className="relative border-l border-border ml-2 space-y-4">
            {changes.map((c) => (
              <li key={c.id} className="ml-5">
                <span className="absolute -left-[5px] mt-1.5 h-2.5 w-2.5 rounded-full bg-primary/70 border border-card" />
                <div className="rounded-lg border border-border bg-card p-3">
                  <div className="flex flex-wrap items-center gap-2 text-xs">
                    <Settings2 className="h-3.5 w-3.5 text-primary" />
                    <span className="font-medium">{c.actor || "Unknown actor"}</span>
                    <span className="px-1.5 py-0.5 rounded bg-secondary/50 text-[10px] uppercase tracking-wider text-muted-foreground">
                      {c.eventType}
                    </span>
                    <span className="ml-auto text-[10px] text-muted-foreground" title={formatDateTime(c.time)}>
                      {relativeTime(c.time)}
                    </span>
                  </div>
                  {c.reason && <p className="mt-2 text-xs text-muted-foreground break-words">{c.reason}</p>}
                </div>
              </li>
            ))}
          </ol>
        )}
      </div>
    </div>
  );
}
