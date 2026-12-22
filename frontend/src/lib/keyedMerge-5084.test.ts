import { describe, expect, it, vi } from "vitest";
import {
  StaleInheritError,
  StaleKeysError,
  mergeKeyedMap,
  mergeMapsIntoDiff,
  mergeMemberList,
} from "./keyedMerge";

describe("mergeKeyedMap (#5084)", () => {
  it("keeps another client's change to a key the operator left alone", () => {
    const out = mergeKeyedMap(
      { ta: "one", tb: "two" },
      { ta: "one-second", tb: "two" },
      { ta: "one", tb: "two-second" },
      "The tag",
    );
    expect(out).toEqual({ ta: "one-second", tb: "two-second" });
  });

  it("applies an added and a removed key onto the stored map", () => {
    const out = mergeKeyedMap(
      { a: 1, b: 2 },
      { b: 2, c: 3 },
      { a: 1, b: 2, d: 4 },
      "The tag",
    );
    expect(out).toEqual({ b: 2, c: 3, d: 4 });
  });

  it("refuses a key both changed, naming it", () => {
    expect(() =>
      mergeKeyedMap({ ta: "1" }, { ta: "2" }, { ta: "3" }, "The tag"),
    ).toThrow(StaleKeysError);
    expect(() =>
      mergeKeyedMap({ ta: "1" }, { ta: "2" }, { ta: "3" }, "The tag"),
    ).toThrow(/The tag ta was changed by someone else/);
  });

  it("accepts a key both changed to the same value", () => {
    expect(mergeKeyedMap({ ta: "1" }, { ta: "2" }, { ta: "2" }, "x")).toEqual({
      ta: "2",
    });
  });
});

describe("mergeMapsIntoDiff (#5084)", () => {
  it("rewrites a changed map and drops one the merge leaves as stored", async () => {
    const diff: Record<string, unknown> = {
      tags: { ta: "one-second", tb: "two" },
      custom_fields: { f: "x" },
    };
    const load = vi.fn().mockResolvedValue({
      tags: { ta: "one", tb: "two-second" },
      custom_fields: { f: "x" },
    });
    await mergeMapsIntoDiff(
      diff,
      { tags: { ta: "one", tb: "two" }, custom_fields: { f: "x" } },
      { tags: { ta: "one-second", tb: "two" }, custom_fields: { f: "x" } },
      load,
    );
    expect(diff).toEqual({ tags: { ta: "one-second", tb: "two-second" } });
  });

  it("does not re-read the row when no map is sent", async () => {
    const load = vi.fn();
    await mergeMapsIntoDiff({ name: "n" }, {}, {}, load);
    expect(load).not.toHaveBeenCalled();
  });
});

describe("custom fields: an empty value is no value (#5084)", () => {
  it("does not read a stored empty value the form leaves out as a removal", () => {
    expect(
      mergeKeyedMap(
        { a: "", b: "1" },
        { b: "1" },
        { a: "", b: "2" },
        "x",
        true,
      ),
    ).toEqual({ a: "", b: "2" });
  });

  it("sets a value on a key stored empty without calling it a conflict", () => {
    expect(mergeKeyedMap({ a: "" }, { a: "v" }, { a: "" }, "x", true)).toEqual({
      a: "v",
    });
  });
});

describe("mergeMemberList (#5084)", () => {
  it("applies only the members the operator added and removed", () => {
    expect(mergeMemberList(["a", "b"], ["a", "c"], ["a", "b", "d"])).toEqual([
      "a",
      "d",
      "c",
    ]);
  });

  it("does not add a member twice or bring back one another client removed", () => {
    expect(mergeMemberList(["a", "b"], ["a", "b", "c"], ["b", "c"])).toEqual([
      "b",
      "c",
    ]);
  });
});

describe("mergeMemberList on numbers (#5387)", () => {
  it("applies an added and a removed status code onto a fresh list", () => {
    expect(mergeMemberList([200, 301], [200, 204], [200, 301, 302])).toEqual([
      200, 302, 204,
    ]);
  });
});

describe("mergeMapsIntoDiff: a null zone list on a row with its own DNS settings (#5693)", () => {
  const was = { dns_additional_zone_ids: [] as string[] };
  const mine = { dns_additional_zone_ids: ["z1"] };

  it("stores the first additional zone when the stored list is null", async () => {
    const diff: Record<string, unknown> = { dns_additional_zone_ids: ["z1"] };
    await mergeMapsIntoDiff(
      diff,
      was,
      mine,
      async () => ({
        dns_inherit_settings: false,
        dns_additional_zone_ids: null,
      }),
      ["dns_additional_zone_ids"],
    );
    expect(diff).toEqual({ dns_additional_zone_ids: ["z1"] });
  });

  it("still refuses when the stored row was switched to inherit", async () => {
    const diff: Record<string, unknown> = { dns_additional_zone_ids: ["z1"] };
    await expect(
      mergeMapsIntoDiff(
        diff,
        was,
        mine,
        async () => ({
          dns_inherit_settings: true,
          dns_additional_zone_ids: null,
        }),
        ["dns_additional_zone_ids"],
      ),
    ).rejects.toBeInstanceOf(StaleInheritError);
  });
});
