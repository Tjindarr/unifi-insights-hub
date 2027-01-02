import { describe, expect, it } from "vitest";

import { parseSyslog } from "./parser.ts";
import { extractFirewall } from "./unifi-firewall.ts";

// Raw line from UniFi Network 10.6.106 (GitHub issue #4), device details anonymized.
const BLOCKED_203 =
  "CEF:0|Ubiquiti|UniFi Network|10.6.106|203|Blocked by Firewall|4|UNIFIcategory=Security UNIFIhost=HD Dream Router 7 dst=192.168.6.5 UNIFIsrcClientAlias=Living Room Cam UNIFIsrcClientHostname=cam-01 UNIFIsrcClientIp=192.168.2.23 UNIFIsrcClientMac=AA:BB:CC:00:11:22 UNIFIsrcClientModel=Camera UNIFIfirewallPolicy=IoT to NAS FW Block UNIFIutcTime=2026-10-18T07:37:12.750Z msg=Living Room Cam was blocked from accessing 192.168.6.5 by the IoT to NAS FW Block Firewall Policy.";

describe("UniFi Network 10.x CEF 'Blocked by Firewall' (event 203)", () => {
  it("takes source from UNIFIsrcClientIp and rule from UNIFIfirewallPolicy", () => {
    const fw = extractFirewall(BLOCKED_203, "unifi-cef");
    expect(fw.src_ip).toBe("192.168.2.23");
    expect(fw.dst_ip).toBe("192.168.6.5");
    expect(fw.rule).toBe("IoT to NAS FW Block");
    expect(fw.action).toBe("deny");
  });

  it("is recognised as a firewall event even without UNIFIcategory", () => {
    const line = BLOCKED_203.replace("UNIFIcategory=Security ", "");
    expect(parseSyslog(line).isFirewall).toBe(true);
    expect(extractFirewall(line, "unifi-cef").message_type).toBe("UNIFI_CEF_FIREWALL");
  });

  it("names the client from the alias in the log line", () => {
    const fw = extractFirewall(BLOCKED_203, "unifi-cef");
    expect(fw.client_mac).toBe("aa:bb:cc:00:11:22");
    expect(fw.client_name).toBe("Living Room Cam");
    expect(fw.client_name_source).toBe("unifi_alias");
  });

  it("still prefers the standard src= key when present", () => {
    const fw = extractFirewall(
      "CEF:0|Ubiquiti|UniFi Network|10.6.106|203|Blocked by Firewall|4|UNIFIcategory=Security src=10.0.0.9 dst=192.168.6.5 UNIFIsrcClientIp=192.168.2.23 UNIFIpolicyName=Named Policy UNIFIfirewallPolicy=Other",
      "unifi-cef",
    );
    expect(fw.src_ip).toBe("10.0.0.9");
    expect(fw.rule).toBe("Named Policy");
  });
});

describe("UniFi IDS/IPS CEF alert parsing (Threat Management)", () => {
  // Shape modelled on UniFi Network CEF threat events (UNIFIcategory=Security +
  // UNIFIipsSignature / UNIFIipsSignatureId / UNIFIrisk + act).
  const IPS_BLOCKED =
    "CEF:0|Ubiquiti|UniFi Network|10.6.106|102|Threat Detected|4|UNIFIcategory=Security UNIFIhost=Berget UDR7 UNIFIipsSignature=ET SCAN Potential SSH Scan UNIFIipsSignatureId=2010935 UNIFIrisk=3 src=203.0.113.9 dst=83.253.187.68 spt=4444 dpt=22 proto=TCP act=blocked UNIFIutcTime=2027-01-02T10:00:00.000Z msg=Threat detected: ET SCAN Potential SSH Scan";
  const IDS_ALERT_ONLY =
    "CEF:0|Ubiquiti|UniFi Network|10.6.106|102|Threat Detected by IDS|3|UNIFIcategory=Security UNIFIhost=Berget UDR7 UNIFIipsSignature=ET POLICY Suspicious DNS Query UNIFIipsSignatureId=2024897 UNIFIrisk=2 src=198.51.100.7 dst=83.253.187.68 spt=5353 dpt=53 proto=UDP act=allowed UNIFIutcTime=2027-01-02T10:00:00.000Z msg=Threat detected by IDS: suspicious DNS query";

  it("recognises a blocked IPS alert as a firewall threat event", () => {
    const p = parseSyslog(`<134>Jan  2 10:00:00 Berget-UDR7 unifi-cef: ${IPS_BLOCKED}`);
    expect(p.appname).toBe("unifi-cef");
    expect(p.isFirewall).toBe(true);

    const fw = extractFirewall(p.message, p.appname);
    expect(fw.message_type).toBe("UNIFI_CEF_FIREWALL");
    expect(fw.event_type).toBe("ips_alert");
    expect(fw.action).toBe("deny");
    expect(fw.rule).toBe("IPS");
    expect(fw.src_ip).toBe("203.0.113.9");
    expect(fw.dst_port).toBe(22);
    expect(fw.reason).toContain("ET SCAN Potential SSH Scan");

    const raw = JSON.parse(fw.raw_json!);
    expect(raw.ips).toBe(true);
    expect(raw.signature).toBe("ET SCAN Potential SSH Scan");
    expect(raw.signatureId).toBe("2010935");
    expect(raw.risk).toBe("3");
    expect(raw.eventName).toBe("Threat Detected");
    expect(raw.severity).toBe("4");
    expect(raw.act).toBe("blocked");
  });

  it("classifies an allowed IDS alert as ids_alert with action allow", () => {
    const fw = extractFirewall(IDS_ALERT_ONLY, "unifi-cef");
    expect(fw.event_type).toBe("ids_alert");
    expect(fw.action).toBe("allow");
    expect(fw.raw_json).toContain("\"ips\":true");
  });

  it("keeps ordinary zone-firewall CEF events as non-IPS firewall events", () => {
    const fw = extractFirewall(
      "CEF:0|Ubiquiti|UniFi Network|10.6.106|203|Blocked by Firewall|4|UNIFIcategory=Security src=10.0.0.9 dst=192.168.6.5 UNIFIpolicyName=IoT to NAS UNIFIpolicyType=BLOCK act=blocked",
      "unifi-cef",
    );
    expect(fw.event_type).toBe("blocked_by_firewall");
    expect(fw.action).toBe("deny");
    const raw = JSON.parse(fw.raw_json!);
    expect(raw.ips).toBe(false);
  });
});
