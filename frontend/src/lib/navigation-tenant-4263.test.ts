import { describe, expect, it } from "vitest";

import { ALL_NAV_DESTINATIONS, filterNav, navEntryVisible } from "./navigation";

const allOn = () => true;
const canAll = () => true;

describe("tenant users' navigation (#4263)", () => {
  it("offers a tenant user only the IPAM pages", () => {
    const shown = ALL_NAV_DESTINATIONS.filter((d) =>
      navEntryVisible(d, allOn, canAll, true),
    ).map((d) => d.to);
    expect(shown.sort()).toEqual(["/ipam", "/ipam/plans", "/ipam/stale"]);
  });

  it("leaves everyone else's navigation unchanged", () => {
    const all = ALL_NAV_DESTINATIONS.filter((d) =>
      navEntryVisible(d, allOn, canAll),
    );
    expect(all.length).toBe(ALL_NAV_DESTINATIONS.length);
    expect(filterNav(ALL_NAV_DESTINATIONS, allOn, canAll, false)).toHaveLength(
      ALL_NAV_DESTINATIONS.length,
    );
  });

  it("gates the Tenants page on its feature module", () => {
    const tenants = ALL_NAV_DESTINATIONS.find((d) => d.to === "/admin/tenants");
    expect(tenants?.module).toBe("ipam.tenants");
    expect(navEntryVisible(tenants!, () => false, canAll)).toBe(false);
    expect(navEntryVisible(tenants!, allOn, canAll)).toBe(true);
  });

  it("hides a tenant entry the user's roles cannot read", () => {
    // A DNS Editor in a tenant has no read on IP spaces, addresses or
    // blocks, so none of the three IPAM pages may be offered (they would
    // open to a 403).
    const dnsOnly = (action: string, resource: string) =>
      action === "read" && resource.startsWith("dns_");
    const shown = ALL_NAV_DESTINATIONS.filter((d) =>
      navEntryVisible(d, allOn, dnsOnly, true),
    );
    expect(shown).toEqual([]);

    const spacesOnly = (action: string, resource: string) =>
      action === "read" && resource === "ip_space";
    expect(
      ALL_NAV_DESTINATIONS.filter((d) =>
        navEntryVisible(d, allOn, spacesOnly, true),
      ).map((d) => d.to),
    ).toEqual(["/ipam"]);
  });

  it("does not apply the tenant grant to users outside a tenant", () => {
    const nothing = () => false;
    const ipam = ALL_NAV_DESTINATIONS.find((d) => d.to === "/ipam");
    expect(navEntryVisible(ipam!, allOn, nothing)).toBe(true);
  });
});
