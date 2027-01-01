import { describe, expect, it } from "vitest";

import { uncoveredTitle } from "./driftTitle";

describe("uncoveredTitle", () => {
  it("lists the ranges", () => {
    expect(
      uncoveredTitle({
        subnets_uncovered_cidrs: ["10.0.0.0/24", "10.0.1.0/24"],
        subnet_ranges_withheld: false,
      }),
    ).toBe("Uncovered: 10.0.0.0/24, 10.0.1.0/24");
  });

  it("says so when every range is left out", () => {
    expect(
      uncoveredTitle({
        subnets_uncovered_cidrs: [],
        subnet_ranges_withheld: true,
      }),
    ).toBe("Ranges of subnets you cannot read are not listed.");
  });

  it("says so beside a partial list", () => {
    expect(
      uncoveredTitle({
        subnets_uncovered_cidrs: ["10.0.0.0/24"],
        subnet_ranges_withheld: true,
      }),
    ).toBe(
      "Uncovered: 10.0.0.0/24. Ranges of subnets you cannot read are not listed.",
    );
  });

  it("is absent when there is nothing to say", () => {
    expect(
      uncoveredTitle({
        subnets_uncovered_cidrs: [],
        subnet_ranges_withheld: false,
      }),
    ).toBeUndefined();
  });
});
