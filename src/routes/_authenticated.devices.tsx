import { createFileRoute } from "@tanstack/react-router";
import { useState } from "react";
import { Check } from "lucide-react";

import { PageHeader } from "@/components/app-shell";
import { DemoBadge } from "@/components/demo-badge";
import { ClientDrawer } from "@/components/client-drawer";
import { useNewDevices } from "@/lib/live";
import { useUI } from "@/lib/ui-store";
import { apiFetch } from "@/lib/auth";
import { formatDateTime, relativeTime } from "@/lib/format";

export const Route = createFileRoute("/_authenticated/devices")({
  head: () => ({ meta: [{ title: "New devices — UniFi Dashboard" }] }),
  component: NewDevicesPage,
});

function NewDevicesPage() {
  const { range } = useUI();
  const { data, isLive } = useNewDevices(range);
  const [drawer, setDrawer] = useState<string | null>(null);
  const [known, setKnown] = useState<Set<string>>(new Set());
  const [msg, setMsg] = useState<string | null>(null);

  async function markKnown(mac: string, name: string | null) {
    try {
      const r = await apiFetch("/api/known", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ kind: "mac", value: mac, label: name ?? "trusted" }),
      });
      if (r.ok) {
        setKnown((s) => new Set(s).add(mac));
        setMsg(`${mac} marked as known — it will stay hidden on the next refresh.`);
      } else setMsg("Could not mark device as known.");
    } catch { setMsg("Could not mark device as known."); }
  }

  const devices = data.devices.filter((d) => !known.has(d.mac));

  return (
    <div>
      <PageHeader
        title="New devices"
        description={`Devices first seen in the database within the last ${range} — flags anything you have not added to the known list`}
        actions={<DemoBadge isLive={isLive} />}
      />
      <div className="p-6 space-y-4">
        {msg && (
          <div className="rounded-md border border-border bg-card px-3 py-2 text-xs text-muted-foreground flex items-center gap-2">
            <Check className="h-3.5 w-3.5 text-chart-2" /> {msg}
          </div>
        )}
        {devices.length === 0 ? (
          <div className="rounded-lg border border-border bg-card p-8 text-center text-xs text-muted-foreground">
            No devices first seen within the selected range ({devices.length === 0 && data.devices.length > 0
              ? "a few were already marked known"
              : "table scans WiFi auth, DHCP, firewall client MACs and internal events"}).
          </div>
        ) : (
          <div className="rounded-lg border border-border bg-card overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-border text-[10px] uppercase tracking-wider text-muted-foreground">
                    <th className="text-left font-medium px-4 py-2">Device</th>
                    <th className="text-left font-medium px-3 py-2">MAC</th>
                    <th className="text-left font-medium px-3 py-2">Vendor (OUI)</th>
                    <th className="text-left font-medium px-3 py-2">IP</th>
                    <th className="text-left font-medium px-3 py-2">First seen</th>
                    <th className="text-left font-medium px-3 py-2">Last seen</th>
                    <th className="text-right font-medium px-3 py-2">Events</th>
                    <th className="text-right font-medium px-4 py-2"></th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {devices.map((d) => (
                    <tr key={d.mac} className="hover:bg-secondary/30">
                      <td className="px-4 py-2.5">
                        <button className="text-left hover:underline" onClick={() => setDrawer(d.mac)}>
                          <div className="font-medium">{d.name ?? d.hostname ?? "(unnamed)"}</div>
                          {d.hostname && d.name !== d.hostname && (
                            <div className="text-[10px] text-muted-foreground">{d.hostname}</div>
                          )}
                        </button>
                      </td>
                      <td className="px-3 py-2.5 font-mono">{d.mac}</td>
                      <td className="px-3 py-2.5 text-muted-foreground">{d.vendor ?? "—"}</td>
                      <td className="px-3 py-2.5 font-mono">{d.ip ?? "—"}</td>
                      <td className="px-3 py-2.5" title={formatDateTime(d.firstSeen)}>{relativeTime(d.firstSeen)}</td>
                      <td className="px-3 py-2.5" title={formatDateTime(d.lastSeen)}>{relativeTime(d.lastSeen)}</td>
                      <td className="px-3 py-2.5 text-right font-mono">{d.events.toLocaleString()}</td>
                      <td className="px-4 py-2.5 text-right">
                        <button
                          onClick={() => markKnown(d.mac, d.name ?? d.hostname)}
                          className="px-2 py-1 rounded border border-border text-[10px] text-muted-foreground hover:bg-secondary/60"
                        >
                          Mark known
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
        {data.oui && !data.oui.loaded && (
          <p className="text-[10px] text-muted-foreground">
            OUI vendor database not loaded yet{data.oui.lastError ? ` (${data.oui.lastError})` : ""} — it refreshes automatically in the background.
          </p>
        )}
      </div>
      <ClientDrawer id={drawer} onClose={() => setDrawer(null)} />
    </div>
  );
}
