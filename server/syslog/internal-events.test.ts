import { describe, expect, it } from "vitest";

import { parseSyslog } from "./parser.ts";
import { extractInternalEvent, parseCefExtensions } from "./internal-events.ts";

const CEF_ROAM =
  "CEF:0|Ubiquiti|UniFi Network|11.1.69|402|WiFi Client Roamed|1|UNIFIcategory=Client Devices UNIFIhost=Berget UDR7 UNIFIconnectedToDeviceName=U7 Pro XG UNIFIconnectedToDeviceIp=172.16.10.66 UNIFIlastConnectedToDeviceName=AC SHD UNIFIlastConnectedToDeviceIp=172.16.10.220 UNIFIclientAlias=Ella iPhone UNIFIclientHostname=EllaiPhone14pro UNIFIclientIp=172.16.10.124 UNIFIclientMac=F0:D7:93:13:59:17 UNIFIwifiChannel=36 UNIFIwifiChannelWidth=80 UNIFIwifiName=Berget UNIFIwifiBand=na UNIFIWiFiRssi=-72 UNIFIutcTime=2027-01-02T10:12:39.569Z msg=Ella iPhone roamed from AC SHD to U7 Pro XG. Connection Info: Ch. 36 (5 GHz, 80 MHz), -72 dBm.";

const CEF_ACCESS =
  "CEF:0|Ubiquiti|UniFi Network|11.1.69|544|Network Accessed|4|UNIFIcategory=Audit UNIFIhost=Berget UDR7 UNIFIaccessMethod=web UNIFIadmin=Unpoller src=172.16.10.183 UNIFIutcTime=2027-01-02T10:07:08.972Z msg=Unpoller accessed UniFi Network using the web. Source IP: 172.16.10.183";

const CEF_DISCONNECT =
  "CEF:0|Ubiquiti|UniFi Network|11.1.69|401|WiFi Client Disconnected|2|UNIFIcategory=Client Devices UNIFIhost=Berget UDR7 UNIFIlastConnectedToDeviceName=U7 Pro XG UNIFIclientAlias=Dreame Robotdamsugare UNIFIclientHostname=dreame_vacuum_r2579h UNIFIclientIp=172.16.10.189 UNIFIclientMac=70:c9:32:e0:bd:8d UNIFIwifiName=Berget UNIFIduration=46m 1s UNIFIutcTime=2027-01-02T10:36:18.747Z msg=Dreame Robotdamsugare disconnected from Berget. Time Connected: 46m 1s.";

// Zone-Based Firewall / IPS CEF — must NOT become an internal event.
const CEF_FIREWALL =
  "CEF:0|Ubiquiti|UniFi Network|10.6.106|203|Blocked by Firewall|4|UNIFIcategory=Security UNIFIhost=HD Dream Router 7 dst=192.168.6.5 UNIFIsrcClientAlias=Living Room Cam UNIFIsrcClientIp=192.168.2.23 UNIFIfirewallPolicy=IoT to NAS FW Block msg=Living Room Cam was blocked.";

function syslogLine(app: string, message: string) {
  return parseSyslog(`<134>Jan  2 10:12:39 Berget-UDR7 ${app}: ${message}`);
}

describe("extractInternalEvent — UniFi CEF client/audit", () => {
  it("parses WiFi Client Roamed", () => {
    const p = syslogLine("unifi-cef", CEF_ROAM);
    expect(p.appname).toBe("unifi-cef");
    expect(p.isFirewall).toBe(false);
    const e = extractInternalEvent(p)!;
    expect(e).not.toBeNull();
    expect(e.source).toBe("cef");
    expect(e.event_type).toBe("wifi_client_roamed");
    expect(e.outcome).toBe("success");
    expect(e.client_mac).toBe("f0:d7:93:13:59:17");
    expect(e.client_ip).toBe("172.16.10.124");
    expect(e.client_name).toBe("Ella iPhone");
    expect(e.vap).toBe("Berget");
    expect(e.rssi).toBe(-72);
    const raw = JSON.parse(e.raw_json!);
    expect(raw.UNIFIconnectedToDeviceName).toBe("U7 Pro XG");
    expect(raw.UNIFIlastConnectedToDeviceName).toBe("AC SHD");
    expect(raw.UNIFIwifiChannel).toBe("36");
  });

  it("parses Network Accessed as an audit event", () => {
    const e = extractInternalEvent(syslogLine("unifi-cef", CEF_ACCESS))!;
    expect(e.event_type).toBe("network_accessed");
    expect(e.outcome).toBe("success");
    expect(e.client_ip).toBe("172.16.10.183");
    expect(e.client_name).toBe("Unpoller");
    expect(e.client_mac).toBeNull();
    const raw = JSON.parse(e.raw_json!);
    expect(raw.category).toBe("Audit");
    expect(raw.UNIFIaccessMethod).toBe("web");
  });

  it("parses WiFi Client Disconnected", () => {
    const e = extractInternalEvent(syslogLine("unifi-cef", CEF_DISCONNECT))!;
    expect(e.event_type).toBe("wifi_client_disconnected");
    expect(e.outcome).toBe("info");
    expect(e.client_name).toBe("Dreame Robotdamsugare");
    expect(e.reason).toContain("disconnected from Berget");
  });

  it("ignores CEF firewall/security lines", () => {
    const p = syslogLine("unifi-cef", CEF_FIREWALL);
    expect(p.isFirewall).toBe(true);
    expect(extractInternalEvent(p)).toBeNull();
  });

  it("splits extension keys with spaces in msg", () => {
    const ext = parseCefExtensions("UNIFIadmin=Bob src=10.0.0.5 msg=Bob accessed UniFi Network using the iOS app.");
    expect(ext.UNIFIadmin).toBe("Bob");
    expect(ext.src).toBe("10.0.0.5");
    expect(ext.msg).toBe("Bob accessed UniFi Network using the iOS app.");
  });
});

describe("extractInternalEvent — hostapd client lifecycle", () => {
  const fd = (msg: string) => syslogLine("hostapd", msg);

  it("parses association and authentication", () => {
    const a = extractInternalEvent(fd("wifi1ap2: STA f0:d7:93:13:59:17 IEEE 802.11: associated (aid 7)"))!;
    expect(a.event_type).toBe("sta_associated");
    expect(a.outcome).toBe("success");
    expect(a.vap).toBe("wifi1ap2");
    expect(a.client_mac).toBe("f0:d7:93:13:59:17");

    const b = extractInternalEvent(fd("wifi1ap2: STA f0:d7:93:13:59:17 IEEE 802.11: authenticated"))!;
    expect(b.event_type).toBe("sta_auth_success");
    expect(b.outcome).toBe("success");
  });

  it("parses disassociation / deauthentication with reason", () => {
    const d = extractInternalEvent(fd("wifi0ap0: STA 70:c9:32:e0:bd:8d IEEE 802.11: disassociated due to inactivity (timer DEAUTH: 0)"))!;
    expect(d.event_type).toBe("sta_disassoc");
    expect(d.outcome).toBe("info");
    expect(d.reason).toBe("inactivity");

    const x = extractInternalEvent(fd("wifi0ap0: STA 70:c9:32:e0:bd:8d IEEE 802.11: deauthenticated due to inactivity (timer DEAUTH: 1)"))!;
    expect(x.event_type).toBe("sta_deauth");
    expect(x.reason).toBe("inactivity");
  });

  it("flags PSK mismatch as an auth failure", () => {
    const f = extractInternalEvent(fd("wifi0ap0: AP-STA-POSSIBLE-PSK-MISMATCH 70:c9:32:e0:bd:8d"))!;
    expect(f.event_type).toBe("sta_auth_failure");
    expect(f.outcome).toBe("failure");
    expect(f.reason).toBe("Possible PSK mismatch");
  });

  it("ignores crypto-handshake detail lines", () => {
    expect(
      extractInternalEvent(fd("wifi0ap0: STA 70:c9:32:e0:bd:8d WPA: received EAPOL-Key frame (2/4 Pairwise)")),
    ).toBeNull();
    expect(
      extractInternalEvent(fd("wpa_driver_nl80211_set_key: ifindex=21 (wifi1ap2) alg=3 addr=0x367d05e8 key_idx=0")),
    ).toBeNull();
  });

  it("ignores unrelated appnames", () => {
    expect(extractInternalEvent(parseSyslog("<134>Jan  2 10:12:39 NASE dnsmasq-dhcp: DHCPACK(br0) 10.0.0.5 aa:bb:cc:dd:ee:ff Watch"))).toBeNull();
  });
});
