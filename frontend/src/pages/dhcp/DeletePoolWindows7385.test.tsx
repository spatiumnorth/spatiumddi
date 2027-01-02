/**
 * @vitest-environment jsdom
 *
 * Delete pool says what a Windows server does without its last dynamic pool
 * (#7385).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const windows = { members: [] as unknown[] };
const pool = (id: string, start: string) => ({
  id,
  name: id,
  start_ip: start,
  end_ip: start,
  pool_type: "dynamic",
});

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
        },
      ]),
    listGroups: () => Promise.resolve([]),
    listStatics: () => Promise.resolve([]),
    listPools: () => Promise.resolve([pool("pool-1", "10.0.0.10")]),
  },
}));
vi.mock("./windowsFailover", () => ({
  useGroupFailover: () => ({ data: { members: windows.members } }),
}));
vi.mock("./WindowsFailoverPanel", () => ({ ScopeServingStrip: () => null }));
vi.mock("./CreateScopeModal", () => ({ CreateScopeModal: () => null }));
vi.mock("./CreatePoolModal", () => ({ CreatePoolModal: () => null }));

const { DHCPSubnetPanel } = await import("./DHCPSubnetPanel");

async function askToDelete() {
  render(
    <QueryClientProvider client={new QueryClient()}>
      <DHCPSubnetPanel subnetId="sub-1" />
    </QueryClientProvider>,
  );
  fireEvent.click(await screen.findByRole("button", { name: "Delete pool" }));
}

afterEach(() => {
  cleanup();
  windows.members = [];
});

describe("Delete pool on a Windows group (#7385)", () => {
  it("says that no address is handed out after the last one", async () => {
    windows.members = [{ server_id: "w" }];
    await askToDelete();
    expect(
      screen.getByText(/Windows will then hand out no address/),
    ).toBeTruthy();
  });

  it("says nothing of the kind for another group", async () => {
    await askToDelete();
    expect(screen.queryByText(/Windows will then/)).toBeNull();
  });
});
