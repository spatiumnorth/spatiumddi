/**
 * @vitest-environment jsdom
 */
import { render } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { BigYellowBanner } from "./ResizeModals";

describe("BigYellowBanner (#2416)", () => {
  it("subnet: tells clients to take the new netmask and offers no resize revert", () => {
    const { container } = render(
      <BigYellowBanner
        oldCidr="10.0.0.0/24"
        newCidr="10.0.0.0/23"
        kind="subnet"
      />,
    );
    const text = container.textContent ?? "";
    expect(text).toContain("reconfigured with the new netmask");
    // #7397 — Split keeps what is there; delete and recreate does not.
    expect(text).toContain("use Tools → Split…");
    expect(text).toContain("takes its addresses, DNS records and DHCP");
    expect(text).not.toContain("recreate");
    expect(text).not.toContain("run the resize again");
    expect(text).not.toContain("To revert");
  });

  it("block: says child subnets are unchanged and no client needs reconfiguring", () => {
    const { container } = render(
      <BigYellowBanner
        oldCidr="10.0.0.0/24"
        newCidr="10.0.0.0/23"
        kind="block"
      />,
    );
    const text = container.textContent ?? "";
    expect(text).toContain("Child subnets are unchanged");
    expect(text).not.toContain("reconfigured with the new netmask");
    expect(text).toContain("A block cannot be split");
    expect(text).toContain("takes every block and subnet in it");
    expect(text).not.toContain("recreate");
  });

  it("does not offer Split where it cannot make the old size (#7397)", () => {
    for (const [oldCidr, newCidr] of [
      ["10.0.0.0/31", "10.0.0.0/30"],
      ["2001:db8::/127", "2001:db8::/126"],
    ]) {
      const { container } = render(
        <BigYellowBanner oldCidr={oldCidr} newCidr={newCidr} kind="subnet" />,
      );
      const text = container.textContent ?? "";
      expect(text).toContain(
        `Split cannot make a subnet as small as ${oldCidr}`,
      );
      expect(text).not.toContain("use Tools");
    }
  });
});
