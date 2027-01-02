// Extract structured firewall / STA-tracker fields from a parsed UniFi syslog line.

export type FirewallFields = {
  rule: string | null;
  action: string | null;
  event_type: string | null;
  message_type: string | null;
  client_mac: string | null;
  src_ip: string | null;
  src_port: number | null;
  dst_ip: string | null;
  dst_port: number | null;
  proto: string | null;
  vap: string | null;
  rssi: number | null;
  reason: string | null;
  raw_json: string | null;
  // Device name carried by the log line itself (UniFi Network 10.x CEF), so
  // the client can be named even when the UniFi API poller is not configured.
  client_name: string | null;
  client_name_source: "unifi_alias" | "unifi_hostname" | null;
};

const EMPTY: FirewallFields = {
  rule: null, action: null, event_type: null, message_type: null,
  client_mac: null, src_ip: null, src_port: null, dst_ip: null, dst_port: null,
  proto: null, vap: null, rssi: null, reason: null, raw_json: null,
  client_name: null, client_name_source: null,
};

const DEAUTH_REASONS: Record<string, string> = {
  "1": "Unspecified",
  "2": "Previous auth no longer valid",
  "3": "Station leaving",
  "4": "Disassociated due to inactivity",
  "6": "Class 2 frame from non-auth STA",
  "7": "Class 3 frame from non-assoc STA",
  "8": "Station leaving",
  "15": "4-way handshake timeout",
  "23": "802.1X auth failed",
};

// Standard (non-UNIFI-prefixed) CEF extension keys that can show up in
// UniFi's Zone-Based Firewall / Threat Management CEF payloads.
const STANDARD_CEF_KEYS = [
  "src", "dst", "spt", "dpt", "proto", "act", "app",
  "deviceInboundInterface", "deviceOutboundInterface",
];

// Normalize the free-form CEF "act" value into the same allow/deny/reject
// vocabulary the legacy iptables-style parser below produces.
function normalizeCefAction(act: string | undefined, eventName: string): string {
  const v = (act ?? eventName).toLowerCase();
  if (/allow|permit|accept/.test(v)) return "allow";
  if (/reject/.test(v)) return "reject";
  if (/block|drop|deny/.test(v)) return "deny";
  return v || "unknown";
}

export function extractFirewall(message: string, appname: string): FirewallFields {
  const result: FirewallFields = { ...EMPTY };

  // UniFi CEF events (appname=unifi-cef) — covers two very different families:
  //   - WiFi Client Connected/Disconnected etc. (client/roam events)
  //   - Zone-Based Firewall traffic + IDS/IPS "Threat Detected" events
  // These need different field mapping, so we branch on the CEF payload shape.
  if (appname === "unifi-cef" || /^CEF:\d+\|Ubiquiti/.test(message)) {
    const header = message.split("|");
    const eventName = header[5] ?? "UniFi event";

    const kv: Record<string, string> = {};
    const keyAlt = `UNIFI[A-Za-z]+|msg|${STANDARD_CEF_KEYS.join("|")}`;
    const re = new RegExp(
      `\\b(${keyAlt})=([^=]+?)(?=\\s+(?:${keyAlt})=|$)`,
      "g"
    );
    let m: RegExpExecArray | null;
    while ((m = re.exec(message)) !== null) kv[m[1]] = m[2].trim();

    // Zone-Based Firewall / IDS-IPS events carry zone and/or policy info —
    // that's the reliable signal that this is a *firewall* event, not a
    // WiFi client event (which never has these fields).
    const isFirewallCef =
      kv.UNIFIsrcZone != null ||
      kv.UNIFIdstZone != null ||
      kv.UNIFIpolicyType != null ||
      kv.UNIFIpolicyName != null ||
      kv.UNIFIfirewallPolicy != null ||
      kv.UNIFIcategory === "Security";

    if (isFirewallCef) {
      // Network 10.x "Blocked by Firewall" (event 203) has no src=/proto=/spt=
      // keys: the source is only in UNIFIsrcClient* and the policy name only
      // in UNIFIfirewallPolicy.
      const policyName = kv.UNIFIpolicyName || kv.UNIFIfirewallPolicy || null;
      const signature = kv.UNIFIipsSignature || null;
      const signatureId = kv.UNIFIipsSignatureId || null;
      const isThreatAlert =
        /threat|ips|ids|intrusion|signature/i.test(eventName) ||
        signature != null ||
        signatureId != null;
      let eventType = eventName.toLowerCase().replace(/\s+/g, "_");
      let action = normalizeCefAction(kv.act, eventName);
      if (isThreatAlert) {
        // Normalize IDS/IPS/threat event names to canonical labels so the UI
        // can highlight them and the export can filter on them.
        const blocked = ["allow", "deny", "reject"].includes(action)
          ? action !== "allow"
          : kv.act
            ? !/allow|alert|permit|pass/i.test(kv.act)
            : true;
        if (/ids|intrusion.detection/i.test(eventName)) eventType = "ids_alert";
        else if (/ips|intrusion.prevention/i.test(eventName) || (signature != null && blocked)) {
          eventType = "ips_alert";
        } else if (signature != null) eventType = "ids_alert";
        else eventType = "threat_detected";
        action = blocked ? "deny" : "allow";
      }

      result.rule = policyName || (isThreatAlert ? "IPS" : `ZBF-${kv.UNIFIpolicyType ?? "Policy"}`);
      result.action = action;
      result.event_type = eventType;
      result.message_type = "UNIFI_CEF_FIREWALL";
      result.src_ip = kv.src ?? kv.UNIFIsrcClientIp ?? null;
      result.dst_ip = kv.dst ?? kv.UNIFIdstClientIp ?? kv.UNIFIdstClientAlias ?? kv.UNIFIdstClientHostname ?? null;
      result.src_port = kv.spt ? Number(kv.spt) : null;
      result.dst_port = kv.dpt ? Number(kv.dpt) : null;
      result.proto = kv.proto ?? null;
      result.client_mac = (kv.UNIFIsrcClientMac || kv.UNIFIdstClientMac || kv.UNIFIdeviceMac || "").toLowerCase() || null;
      if (kv.UNIFIsrcClientMac) {
        if (kv.UNIFIsrcClientAlias) {
          result.client_name = kv.UNIFIsrcClientAlias;
          result.client_name_source = "unifi_alias";
        } else if (kv.UNIFIsrcClientHostname) {
          result.client_name = kv.UNIFIsrcClientHostname;
          result.client_name_source = "unifi_hostname";
        }
      }
      result.reason = signature || kv.msg || eventName;
      result.raw_json = JSON.stringify({
        srcZone: kv.UNIFIsrcZone ?? null,
        dstZone: kv.UNIFIdstZone ?? null,
        policyType: kv.UNIFIpolicyType ?? null,
        policyName,
        risk: kv.UNIFIrisk ?? null,
        signature,
        signatureId,
        app: kv.app ?? null,
        ips: isThreatAlert,
        eventName,
        severity: header[6] ?? null,
        act: kv.act ?? null,
      });
      return result;
    }

    // Fall through to the original WiFi-client CEF handling.
    result.rule = "UNIFI-CEF";
    result.event_type = eventName.toLowerCase().replace(/\s+/g, "_");
    result.message_type = "UNIFI_CEF";
    result.action = /disconnect|fail|block/i.test(eventName) ? "failure" : "success";
    result.client_mac = (kv.UNIFIclientMac || "").toLowerCase() || null;
    result.src_ip = kv.UNIFIclientIp || null;
    result.vap = kv.UNIFIwifiName ? `${kv.UNIFIwifiName} (${kv.UNIFIwifiBand ?? "?"})` : null;
    result.rssi = kv.UNIFIWiFiRssi ? Number(kv.UNIFIWiFiRssi) : null;
    result.reason = kv.msg || eventName;
    result.raw_json = JSON.stringify(kv);
    return result;
  }


  // STA-tracker / wifi assoc JSON blob
  const jsonStart = message.indexOf("{");
  if (jsonStart >= 0 && /STA[-_]TRACKER|STA_ASSOC|stahtd/.test(message + appname)) {
    try {
      const raw = JSON.parse(message.slice(jsonStart)) as Record<string, unknown>;
      result.raw_json = JSON.stringify(raw);
      result.rule = "STA-TRACKER";
      result.message_type = (raw.message_type as string) ?? null;
      result.event_type = (raw.event_type as string) ?? null;
      result.action = result.event_type === "failure" ? "failure" : "success";
      result.client_mac = (raw.mac as string) ?? null;
      result.vap = (raw.vap as string) ?? null;
      result.rssi = raw.auth_rssi != null ? Number(raw.auth_rssi) : null;
      const dr = raw.deauth_reason as string | undefined;
      if (dr) result.reason = DEAUTH_REASONS[dr] ?? `reason=${dr}`;
      return result;
    } catch {
      /* fall through */
    }
  }

  // Kernel UFW / iptables style: [UFW BLOCK] or UniFi rule tag [WAN_LOCAL-2000-D]
  const ufw = message.match(/\[(UFW|UBNT|FW)[\s_-]+(BLOCK|ALLOW|DENY|DROP|REJECT|ACCEPT)\]/i);
  // Support both [RULE-ID-ACTION] and newer [RULE-ACTION-ID] tag orders
  const unifiTag =
    message.match(/\[([A-Z0-9_]+)-([A-Z])-(\d+)\]/) ||
    message.match(/\[([A-Z0-9_]+)-(\d+)-([A-Z])\]/);
  if (ufw || unifiTag) {
    if (ufw) {
      result.rule = ufw[1].toUpperCase();
      const act = ufw[2].toUpperCase();
      result.action = act === "ACCEPT" || act === "ALLOW" ? "allow" : "deny";
    } else if (unifiTag) {
      // Detect which capture group is the action letter
      const isActionFirst = /^[A-Z]$/.test(unifiTag[2]);
      const code = isActionFirst ? unifiTag[2] : unifiTag[3];
      const id = isActionFirst ? unifiTag[3] : unifiTag[2];
      result.rule = `${unifiTag[1]}-${id}`;
      result.action = code === "A" ? "allow" : code === "R" ? "reject" : "deny";
    }

    // Friendly rule name from DESCR="[CHAIN]Rule Name" — prefer it over the numeric ID
    const descr = message.match(/\bDESCR="([^"]+)"/)?.[1];
    if (descr) {
      // Strip the leading [CHAIN] prefix that duplicates the tag
      const cleaned = descr.replace(/^\[[^\]]+]\s*/, "").trim();
      if (cleaned) result.rule = cleaned;
    }

    result.src_ip = message.match(/\bSRC=([^\s]+)/)?.[1] ?? null;
    result.dst_ip = message.match(/\bDST=([^\s]+)/)?.[1] ?? null;
    const spt = message.match(/\bSPT=(\d+)/)?.[1];
    const dpt = message.match(/\bDPT=(\d+)/)?.[1];
    result.src_port = spt ? Number(spt) : null;
    result.dst_port = dpt ? Number(dpt) : null;
    result.proto = message.match(/\bPROTO=(\w+)/)?.[1] ?? null;

    // Extract client MAC from the iptables MAC= field.
    // Format: <dstMAC 6B>:<srcMAC 6B>:<ethertype 2B>, hex bytes separated by ":".
    // For LAN → WAN (IN=br0) the SOURCE half is the client.
    // For WAN → LOCAL (IN=eth3) the source is upstream, so we keep null.
    const macField = message.match(/\bMAC=([0-9a-f:]+)/i)?.[1];
    const inIface = message.match(/\bIN=([^\s]+)/)?.[1] ?? "";
    if (macField) {
      const parts = macField.split(":");
      if (parts.length >= 14 && /^br|^lan|^eth[0-2]/i.test(inIface)) {
        // bytes 7..12 (0-indexed 6..11) = source MAC
        result.client_mac = parts.slice(6, 12).join(":").toLowerCase();
      }
    }

    result.raw_json = JSON.stringify({
      src: result.src_ip, dst: result.dst_ip, spt: result.src_port, dpt: result.dst_port,
      proto: result.proto, rule: result.rule, action: result.action,
      descr: descr ?? null, in: inIface || null,
      out: message.match(/\bOUT=([^\s]+)/)?.[1] ?? null,
      client_mac: result.client_mac,
    });
    return result;
  }

  return result;
}
