import { describe, expect, it } from "vitest";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { OuiLookup, macPrefix, parseOuiCsv } from "./oui.ts";

const SAMPLE = `Registry,Assignment,Organization Name,Organization Address
MA-L,286FB9,"Nokia Shanghai Bell Co., Ltd.","Somewhere"
MA-L,70C932,"Apple, Inc.","Cupertino"
MA-L,001122,"Acme ""Quoted"" Corp","Addr"
`;

describe("OUI lookup", () => {
  it("parses the IEEE CSV including quoted fields", () => {
    const map = parseOuiCsv(SAMPLE);
    expect(map.get("286FB9")).toBe("Nokia Shanghai Bell Co., Ltd.");
    expect(map.get("70C932")).toBe("Apple, Inc.");
    expect(map.get("001122")).toBe('Acme "Quoted" Corp');
    expect(map.size).toBe(3);
    expect(macPrefix("70:C9:32:E0:BD:8D")).toBe("70C932");
  });

  it("loads from disk and looks up vendors", async () => {
    const dir = mkdtempSync(join(tmpdir(), "oui-"));
    const file = join(dir, "oui.csv");
    writeFileSync(file, SAMPLE);
    try {
      const oui = new OuiLookup(file, { fetchFn: (async () => { throw new Error("no network"); }) as typeof fetch });
      // init() sees a fresh file (just written) so it loads from disk without refreshing.
      const { statSync } = await import("node:fs");
      void statSync(file);
      oui.init();
      expect(oui.lookup("70:c9:32:e0:bd:8d")).toBe("Apple, Inc.");
      expect(oui.lookup("aa:bb:cc:dd:ee:ff")).toBeNull();
      expect(oui.status().loaded).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("downloads and caches when no file exists", async () => {
    const dir = mkdtempSync(join(tmpdir(), "oui-"));
    const file = join(dir, "oui.csv");
    let calls = 0;
    const fakeFetch = (async () => {
      calls++;
      return new Response(SAMPLE, { status: 200 });
    }) as typeof fetch;
    try {
      const oui = new OuiLookup(file, { fetchFn: fakeFetch });
      oui.init();
      // Wait for the background refresh to finish.
      for (let i = 0; i < 50 && !oui.lookup("286fb9"); i++) await new Promise((r) => setTimeout(r, 10));
      expect(calls).toBe(1);
      expect(oui.lookup("286fb9")).toBe("Nokia Shanghai Bell Co., Ltd.");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
