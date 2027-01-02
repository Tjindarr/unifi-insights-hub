import { describe, expect, it } from "vitest";

import { parseSyslog } from "./parser.ts";
import { DEFAULT_NOISE_PATTERNS, applyNoiseFilter } from "./enrichers.ts";

function filterLine(line: string, action: "drop" | "downgrade" = "drop") {
  const parsed = parseSyslog(line);
  return { parsed, decision: applyNoiseFilter(parsed, { enabled: true, action, patterns: [] }) };
}

const NOISE: Array<[string, string]> = [
  ["systemd timer", "<30>Jan  2 10:10:00 Berget-UDR7 systemd: Starting hostapd-global-check.service - Hostapd Global Check Service..."],
  ["earlyoom mem", "<30>Jan  2 10:10:00 Berget-UDR7 earlyoom: mem avail:   818 of  2870 MiB (28.53%), swap free: 1236 of 1435 MiB (86.19%)"],
  ["earlyoom psi", "<30>Jan  2 10:10:00 Berget-UDR7 earlyoom: psi mem  some avg10= 1.23 avg60= 0.50, full avg10= 0.00"],
  ["wevent scan", "<30>Jan  2 10:10:00 U7ProXG wevent: [info ] scan radio=wifi0 band=ng ch=6"],
  ["wevent rrm", "<30>Jan  2 10:10:00 U7ProXG wevent: wevent.rrm_scan(): scan radio=wifi1 band=na ch=36"],
  ["wevent tick", "<30>Jan  2 10:10:00 Berget-UDR7 wevent: wevent.neighbor_tick_handler(): tick RR band=ng ch=1 (announced=0, queue=0, next_in=5s)"],
  ["wevent dispatch", "<30>Jan  2 10:10:00 Berget-UDR7 wevent: [info ] Dispatching to handler for method=11"],
  ["kernel FWLOG", "<28>Jan  2 10:10:00 ACSHD kernel: [15794421.144253] [wifi2] FWLOG: [64132323] WHAL_ERROR_RESET_CHANNEL (  )"],
  ["mcad anomalies", "<30>Jan  2 10:10:00 U7ProXG mcad: wireless_agg_stats.log_sta_anomalies(): bssid=90:41:b2:b0:d3:ea radio=wifi1 vap=wifi1ap2"],
  ["syswrapper rrm", "<30>Jan  2 10:34:00 ACSHD syswrapper: Trigger rrm scan(2): sleep 5;iwpriv wifi2ap5 acsrrm 10; sleep 5;"],
  ["hostapd EAPOL", "<30>Jan  2 10:12:00 U7ProXG hostapd: wifi0ap0: STA 70:c9:32:e0:bd:8d WPA: received EAPOL-Key frame (2/4 Pairwise)"],
  ["hostapd set_key", "<30>Jan  2 10:12:00 U7ProXG hostapd: wpa_driver_nl80211_set_key: ifindex=21 (wifi1ap2) alg=3 addr=0x367d05e8 key_idx=0 set_tx=1"],
];

const KEEP: Array<[string, string]> = [
  ["firewall block", "<134>Jan  2 10:10:00 Berget-UDR7 kernel: [WAN_LOCAL-D-2000] DESCR=\"[WAN_LOCAL]Block All Traffic\" IN=eth8 OUT= MAC=aa:bb:cc:dd:ee:ff SRC=1.2.3.4 DST=83.253.187.68 LEN=60 PROTO=TCP SPT=1234 DPT=23"],
  ["CEF roam", "<134>Jan  2 10:12:00 Berget-UDR7 unifi-cef: CEF:0|Ubiquiti|UniFi Network|11.1.69|402|WiFi Client Roamed|1|UNIFIcategory=Client Devices UNIFIhost=Berget UDR7 UNIFIclientMac=f0:d7:93:13:59:17 msg=Roamed."],
  ["hostapd associated", "<30>Jan  2 10:12:00 U7ProXG hostapd: wifi1ap2: STA f0:d7:93:13:59:17 IEEE 802.11: associated (aid 7)"],
  ["hostapd authenticated", "<30>Jan  2 10:12:00 U7ProXG hostapd: wifi1ap2: STA f0:d7:93:13:59:17 IEEE 802.11: authenticated"],
  ["hostapd deauth", "<30>Jan  2 10:12:00 ACSHD hostapd: wifi0ap0: STA 70:c9:32:e0:bd:8d IEEE 802.11: deauthenticated due to inactivity"],
  ["hostapd PSK mismatch", "<30>Jan  2 10:12:00 U7ProXG hostapd: wifi0ap0: AP-STA-POSSIBLE-PSK-MISMATCH 70:c9:32:e0:bd:8d"],
  ["STA-TRACKER blob", "<30>Jan  2 10:12:00 U7ProXG stahtd: stahtd[1234]: [STA-TRACKER].stahtd_dump_event(): {\"message_type\":\"STA_ASSOC_TRACKER\",\"event_type\":\"association\",\"mac\":\"f0:d7:93:13:59:17\"}"],
  ["DHCP", "<30>Jan  2 10:46:00 Berget-UDR7 dnsmasq-dhcp: DHCPACK(br0) 172.16.10.51 22:c0:6c:f3:01:b0 Watch"],
  ["kernel unrelated", "<28>Jan  2 10:10:00 U7ProXG kernel: [1.0] [wifi0] FWLOG: [123] SOME_OTHER_EVENT"],
];

describe("default noise patterns", () => {
  for (const [name, line] of NOISE) {
    it(`drops ${name}`, () => {
      const { decision } = filterLine(line);
      expect(decision.drop).toBe(true);
    });
  }

  for (const [name, line] of KEEP) {
    it(`keeps ${name}`, () => {
      const { decision } = filterLine(line);
      expect(decision.drop).toBe(false);
    });
  }

  it("downgrades instead of dropping when configured", () => {
    const { decision } = filterLine(NOISE[0][1], "downgrade");
    expect(decision.drop).toBe(false);
    expect(decision.downgradeTo).toBe("debug");
  });

  it("does nothing when the filter is disabled", () => {
    const parsed = parseSyslog(NOISE[0][1]);
    const decision = applyNoiseFilter(parsed, { enabled: false, action: "drop", patterns: [] });
    expect(decision.drop).toBe(false);
  });

  it("appends user patterns after the defaults", () => {
    const parsed = parseSyslog("<134>Jan  2 10:10:00 host app: user-noise-marker here");
    const decision = applyNoiseFilter(parsed, {
      enabled: true,
      action: "drop",
      patterns: ["user-noise-marker"],
    });
    expect(decision.drop).toBe(true);
    expect(DEFAULT_NOISE_PATTERNS.length).toBeGreaterThan(4);
  });
});
