import { describe, expect, it } from "vitest";
import { addressSortKey } from "./cidr";

describe("addressSortKey (#6842)", () => {
  it("orders addresses of both families by their value", () => {
    const shuffled = [
      "2001:db8::1000",
      "10.0.0.10",
      "2001:db8::a00",
      "10.0.0.9",
      "2001:db8::200",
    ];
    const sorted = [...shuffled].sort((a, b) =>
      addressSortKey(a) < addressSortKey(b) ? -1 : 1,
    );
    expect(sorted).toEqual([
      "10.0.0.9",
      "10.0.0.10",
      "2001:db8::200",
      "2001:db8::a00",
      "2001:db8::1000",
    ]);
  });
});
