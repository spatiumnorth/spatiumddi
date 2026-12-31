/**
 * @vitest-environment jsdom
 *
 * New DHCP Scope says what a blank pool does on a Windows group (#7385).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { DHCPScope } from "@/lib/api";

const updateScope = vi.fn((..._args: unknown[]) => Promise.resolve({}));
const getScope = vi.fn();

vi.mock("@/lib/api", () => ({
  dhcpApi: {
    listGroups: () => Promise.resolve([{ id: "g", name: "g", mode: "hot" }]),
    listOptionCodes: () => Promise.resolve([]),
    listOptionTemplates: () => Promise.resolve([]),
    listPxeProfiles: () => Promise.resolve([]),
    getScope: () => getScope(),
    updateScope: (...args: unknown[]) => updateScope(...args),
  },
  ipamApi: {
    getSubnet: () =>
      Promise.resolve({ id: "sub", network: "10.5.7.0/24", name: "lab" }),
    listSubnets: () => Promise.resolve([]),
    getEffectiveSubnetDhcp: () => Promise.resolve({}),
  },
  settingsApi: { get: () => Promise.resolve({}) },
}));
// The group's Windows members, per test.
const windows = { members: [] as unknown[] };
vi.mock("./windowsFailover", () => ({
  GROUP_FAILOVER_QUERY_KEY: "dhcp-group-failover",
  useGroupFailover: () => ({
    data: { members: windows.members, relationships: [], scopes: [] },
  }),
}));

const { CreateScopeModal } = await import("./CreateScopeModal");

const SCOPE = {
  id: "scope-1",
  group_id: "g",
  subnet_id: "sub",
  name: "",
  description: "",
  enabled: true,
  lease_time: 3600,
  options: [],
} as unknown as DHCPScope;

function form(): HTMLFormElement {
  return document.querySelector("form") as HTMLFormElement;
}

function open(scope?: DHCPScope, onClose: () => void = () => {}) {
  getScope.mockResolvedValue(scope);
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <CreateScopeModal scope={scope} subnetId="sub" onClose={onClose} />
    </QueryClientProvider>,
  );
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  windows.members = [];
});

describe("CreateScopeModal on a Windows group", () => {
  it("says that a blank pool hands out nothing", async () => {
    windows.members = [{ server_id: "w" }];
    open(undefined);
    expect(
      await screen.findByText(/Windows hands out no address/),
    ).toBeTruthy();
  });
});
