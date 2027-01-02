// Utilities for classifying IP addresses and looking up GeoIP / threat info
// via the server-side /api/ipinfo proxy (ip-api.com + optional AbuseIPDB).

import { useQuery } from "@tanstack/react-query";

import { apiFetch, UnauthorizedError } from "./auth";

/** RFC1918 / loopback / link-local / multicast / CGNAT. */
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

/** Pick the side of the conversation that is on the public internet, if any. */
export function externalIp(e: { srcIp?: string | null; dstIp?: string | null }): string | null {
  if (e.srcIp && !isPrivateIp(e.srcIp)) return e.srcIp;
  if (e.dstIp && !isPrivateIp(e.dstIp)) return e.dstIp;
  return null;
}

/** Convert a 2-letter ISO country code into a flag emoji. */
export function ccToFlag(cc?: string | null): string {
  if (!cc || cc.length !== 2) return "🌐";
  const A = 0x1f1e6;
  const up = cc.toUpperCase();
  return String.fromCodePoint(A + up.charCodeAt(0) - 65, A + up.charCodeAt(1) - 65);
}

export type IpInfo = {
  country?: string;
  cc?: string;
  city?: string;
  isp?: string;
  asn?: string;
  org?: string;
  ptr?: string;
  abuseScore?: number;
  abuseReports?: number;
  /** Local blocklist feed ids that flag this IP (reported separately from abuseScore). */
  threatFeeds?: string[];
  /** Marked as known/trusted in Settings. */
  known?: { label: string | null; kind: string } | null;
};

export type ThreatTier = "unknown" | "clean" | "low" | "medium" | "high" | "known";

/** Threat tier derived from AbuseIPDB confidence score (0..100). */
export function threatTier(score?: number): Exclude<ThreatTier, "known"> {
  if (score == null) return "unknown";
  if (score >= 75) return "high";
  if (score >= 40) return "medium";
  if (score >= 10) return "low";
  return "clean";
}

/**
 * Effective threat tier for an IP, used for display and filtering. A local
 * blocklist hit counts as high on its own, even when AbuseIPDB has no
 * confidence score (feed matches are never written as a fake 100% score).
 * Known/trusted targets always show as neutral "known".
 */
export function ipThreatTier(info?: Pick<IpInfo, "abuseScore" | "threatFeeds" | "known">): ThreatTier {
  if (info?.known) return "known";
  if (info?.threatFeeds?.length) return "high";
  return threatTier(info?.abuseScore);
}

export function useIpInfo(ips: string[]) {
  const sorted = Array.from(new Set(ips.filter(Boolean))).sort();
  const key = sorted.join(",");
  return useQuery<Record<string, IpInfo>>({
    queryKey: ["ipinfo", key],
    enabled: sorted.length > 0,
    staleTime: 6 * 60 * 60 * 1000,
    refetchOnWindowFocus: false,
    retry: (failureCount, error) => !(error instanceof UnauthorizedError) && failureCount < 3,
    queryFn: async () => {
      const out: Record<string, IpInfo> = {};
      for (let i = 0; i < sorted.length; i += 80) {
        const chunk = sorted.slice(i, i + 80);
        const r = await apiFetch(`/api/ipinfo?ips=${encodeURIComponent(chunk.join(","))}`);
        if (!r.ok) continue;
        const j = (await r.json()) as { data?: Record<string, IpInfo> };
        Object.assign(out, j.data ?? {});
      }
      return out;
    },
  });
}
