import { describe, expect, it } from "vitest";

import { poolCovering } from "./dhcpPools";

const pools = [
  { type: "dynamic", startInt: 110, endInt: 190 },
  { type: "excluded", startInt: 130, endInt: 139 },
];

describe("poolCovering", () => {
  it("reads an excluded range inside a dynamic pool as excluded (#6198)", () => {
    expect(poolCovering(pools, 135)?.type).toBe("excluded");
    expect(poolCovering(pools, 130, 139)?.type).toBe("excluded");
  });

  it("leaves the rest of the pool dynamic", () => {
    expect(poolCovering(pools, 129)?.type).toBe("dynamic");
    expect(poolCovering(pools, 140, 190)?.type).toBe("dynamic");
  });

  it("returns undefined outside every pool", () => {
    expect(poolCovering(pools, 200)).toBeUndefined();
  });
});
