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
