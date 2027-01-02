import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { DatabaseSync } from "node:sqlite";

import {
  buildKnownMatcher,
  listKnown,
  normalizeKnownValue,
  removeKnown,
  upsertKnown,
} from "./known.ts";

describe("known targets", () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let db: any;
  beforeEach(() => {
    db = new DatabaseSync(":memory:");
    db.exec(`CREATE TABLE known_targets (
      id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, value TEXT NOT NULL,
      label TEXT, note TEXT, created_at INTEGER NOT NULL
    )`);
  });
  afterEach(() => db.close());

  it("normalizes IP, CIDR and MAC values and rejects invalid input", () => {
    expect(normalizeKnownValue("ip", " 203.0.113.7 ")).toBe("203.0.113.7");
    expect(normalizeKnownValue("ip", "999.1.1.1")).toBeNull();
    expect(normalizeKnownValue("cidr", "85.217.140.77/24")).toBe("85.217.140.0/24");
    expect(normalizeKnownValue("cidr", "10.0.0.0/33")).toBeNull();
    expect(normalizeKnownValue("mac", "AA-BB-CC-DD-EE-FF")).toBe("aa:bb:cc:dd:ee:ff");
    expect(normalizeKnownValue("mac", "zz:bb:cc:dd:ee:ff")).toBeNull();
  });

  it("upserts, lists, removes and matches exact IP / CIDR / MAC", () => {
    expect(upsertKnown(db, { kind: "ip", value: "1.2.3.4", label: "work" }).ok).toBe(true);
    expect(upsertKnown(db, { kind: "cidr", value: "203.0.113.0/24", label: "tests" }).ok).toBe(true);
    expect(upsertKnown(db, { kind: "mac", value: "AA:BB:CC:DD:EE:FF", label: "laptop" }).ok).toBe(true);
    expect(upsertKnown(db, { kind: "ip", value: "nope" }).ok).toBe(false);

    const entries = listKnown(db);
    expect(entries).toHaveLength(3);

    const m = buildKnownMatcher(db);
    expect(m.matchIp("1.2.3.4")?.label).toBe("work");
    expect(m.matchIp("203.0.113.99")?.label).toBe("tests");
    expect(m.matchIp("203.0.114.1")).toBeNull();
    expect(m.matchMac("aa:bb:cc:dd:ee:ff")?.label).toBe("laptop");
    expect(m.matchMac("11:22:33:44:55:66")).toBeNull();

    // Upsert same value updates label instead of duplicating
    upsertKnown(db, { kind: "ip", value: "1.2.3.4", label: "work v2" });
    expect(listKnown(db)).toHaveLength(3);
    expect(buildKnownMatcher(db).matchIp("1.2.3.4")?.label).toBe("work v2");

    const id = entries.find((e) => e.kind === "ip")!.id;
    expect(removeKnown(db, id)).toBe(true);
    expect(listKnown(db)).toHaveLength(2);
    expect(removeKnown(db, 99999)).toBe(false);
  });
});
