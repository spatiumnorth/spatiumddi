/**
 * @vitest-environment jsdom
 *
 * #6135: the scope delete confirm on the IPAM subnet's DHCP tab counts the DNS
 * aliases on the reserved addresses, from the scope's delete preview.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const previewDeleteScope = vi.fn(() => Promise.resolve({ alias_count: 3 }));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    dhcpApi: {
      listScopesBySubnet: () =>
        Promise.resolve([
          {
            id: "scope-1",
            name: "staff",
            subnet_id: "sub-1",
            group_id: "grp-1",
            address_family: "ipv4",
            lease_time: 86400,
            enabled: true,
            ddns_enabled: false,
          },
        ]),
      listGroups: () => Promise.resolve([]),
      listStatics: () => Promise.resolve([]),
      listPools: () => Promise.resolve([]),
      previewDeleteScope,
    },
  };
});
vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return { ...actual, usePermissions: () => ({ can: () => true }) };
});
vi.mock("./WindowsFailoverPanel", () => ({ ScopeServingStrip: () => null }));
vi.mock("./CreateScopeModal", () => ({ CreateScopeModal: () => null }));
vi.mock("./CreatePoolModal", () => ({ CreatePoolModal: () => null }));

const { DHCPSubnetPanel } = await import("./DHCPSubnetPanel");
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("scope delete confirm (#6135)", () => {
  it("counts the aliases on reserved addresses", async () => {
    render(
      <QueryClientProvider client={new QueryClient()}>
        <DHCPSubnetPanel subnetId="sub-1" />
      </QueryClientProvider>,
    );
    fireEvent.click(
      await screen.findByRole("button", { name: "Delete scope" }),
    );
    expect(
      await screen.findByText(/3 DNS aliases on reserved addresses/),
    ).toBeTruthy();
    expect(previewDeleteScope).toHaveBeenCalledWith("scope-1");
  });
});
