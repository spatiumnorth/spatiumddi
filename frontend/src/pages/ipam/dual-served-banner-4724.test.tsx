/**
 * @vitest-environment jsdom
 *
 * #4724: the subnet banner for a subnet two DHCP systems answer for. Nothing
 * renders for a single system, and a failed read adds no error of its own.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { DualServedBanner } from "./DualServedBanner";
import { dhcpApi, type DHCPDualServedSubnet } from "@/lib/api";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const finding = (severity: DHCPDualServedSubnet["severity"]) =>
  ({
    subnet_id: "s1",
    network: "10.0.0.0/24",
    severity,
    sides: [
      { name: "kea-main", system: "kea" },
      { name: "win-dhcp", system: "windows_dhcp" },
    ],
    conflicts: [],
  }) as unknown as DHCPDualServedSubnet;

function mount(enabled = true) {
  const qc = new QueryClient();
  return render(
    <QueryClientProvider client={qc}>
      <DualServedBanner subnetId="s1" enabled={enabled} />
    </QueryClientProvider>,
  );
}

describe("DualServedBanner", () => {
  it("names both systems and says the ranges overlap", async () => {
    vi.spyOn(dhcpApi, "getSubnetDualServed").mockResolvedValue(
      finding("range_overlap"),
    );
    mount();
    const banner = await screen.findByTestId("dual-served-banner");
    expect(banner.textContent).toContain("kea-main, win-dhcp");
    expect(banner.textContent).toContain("both can hand out the same address");
  });

  it("uses the milder wording for a prefix-only overlap", async () => {
    vi.spyOn(dhcpApi, "getSubnetDualServed").mockResolvedValue(
      finding("prefix_overlap"),
    );
    mount();
    const banner = await screen.findByTestId("dual-served-banner");
    expect(banner.textContent).toContain("receive an offer from each");
  });

  it("says a firewall's range is inferred from its leases", async () => {
    const f = finding("prefix_overlap");
    (f.sides[1] as { ranges_inferred?: boolean }).ranges_inferred = true;
    vi.spyOn(dhcpApi, "getSubnetDualServed").mockResolvedValue(f);
    mount();
    const banner = await screen.findByTestId("dual-served-banner");
    expect(banner.textContent).toContain("inferred from the leases");
  });

  it("renders nothing for a single system, a failed read, or when disabled", async () => {
    const spy = vi
      .spyOn(dhcpApi, "getSubnetDualServed")
      .mockResolvedValue(null);
    const { container, unmount } = mount();
    await waitFor(() => expect(spy).toHaveBeenCalled());
    expect(container.textContent).toBe("");
    unmount();

    spy.mockRejectedValue(new Error("403"));
    const failed = mount();
    await waitFor(() => expect(spy).toHaveBeenCalledTimes(2));
    expect(failed.container.textContent).toBe("");
    failed.unmount();

    spy.mockClear();
    mount(false);
    expect(spy).not.toHaveBeenCalled();
  });
});
