/**
 * @vitest-environment jsdom
 *
 * #5689 — Extend upward / downward from Suggest a range seeds Edit Pool with
 * the extended end only. The suggestion's other end is as old as the
 * suggestion, so putting it back would undo another client's change.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const prefills: unknown[] = [];
const suggestion = (kind: string) => ({
  kind,
  start_ip: "10.0.0.101",
  end_ip: "10.0.0.254",
  size: 154,
  seen_answering_count: 0,
  resulting_start: "10.0.0.50",
  resulting_end: "10.0.0.254",
});
const fixture = { kind: "extends_after" };

vi.mock("@/lib/api", () => ({
  authApi: {
    myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
  },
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
    listGroups: () => Promise.resolve([{ id: "grp-1", name: "g" }]),
    listStatics: () => Promise.resolve([]),
    listPools: () =>
      Promise.resolve([
        {
          id: "pool-1",
          name: "default",
          start_ip: "10.0.0.50",
          end_ip: "10.0.0.100",
          pool_type: "dynamic",
        },
      ]),
    poolExpansionSuggestions: () =>
      Promise.resolve({
        subnet: "10.0.0.0/24",
        suggestions: [suggestion(fixture.kind)],
      }),
  },
}));
vi.mock("./WindowsFailoverPanel", () => ({ ScopeServingStrip: () => null }));
vi.mock("./CreateScopeModal", () => ({ CreateScopeModal: () => null }));
vi.mock("./CreatePoolModal", () => ({
  CreatePoolModal: (p: { prefill?: unknown }) => {
    prefills.push(p.prefill);
    return null;
  },
}));

const { DHCPSubnetPanel } = await import("./DHCPSubnetPanel");

afterEach(() => {
  cleanup();
  prefills.length = 0;
});

async function extend(kind: string, label: string) {
  fixture.kind = kind;
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <DHCPSubnetPanel subnetId="sub-1" />
    </QueryClientProvider>,
  );
  fireEvent.click(await screen.findByLabelText("Suggest a range"));
  fireEvent.click(await screen.findByText(label));
}

describe("Extend from Suggest a range (#5689)", () => {
  it("Extend upward prefills the end alone", async () => {
    await extend("extends_after", "Extend upward");
    expect(prefills.at(-1)).toEqual({ end_ip: "10.0.0.254" });
  });

  it("Extend downward prefills the start alone", async () => {
    await extend("extends_before", "Extend downward");
    expect(prefills.at(-1)).toEqual({ start_ip: "10.0.0.50" });
  });
});
