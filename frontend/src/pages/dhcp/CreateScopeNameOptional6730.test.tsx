/**
 * @vitest-environment jsdom
 *
 * An imported scope has no name; editing it must not ask for one (#6730).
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
vi.mock("./windowsFailover", () => ({
  GROUP_FAILOVER_QUERY_KEY: "dhcp-group-failover",
  useGroupFailover: () => ({ data: undefined }),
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

function name(): HTMLInputElement {
  return screen.getByText("Name", { selector: "label" })
    .nextElementSibling as HTMLInputElement;
}

function open(scope?: DHCPScope) {
  getScope.mockResolvedValue(scope);
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <CreateScopeModal scope={scope} subnetId="sub" onClose={() => {}} />
    </QueryClientProvider>,
  );
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("CreateScopeModal name (#6730)", () => {
  it("saves a scope that has no name, and sends none", async () => {
    open(SCOPE);
    await waitFor(() => expect(name()).toBeTruthy());
    expect(name().required).toBe(false);
    // The group list has answered once its option is there.
    await screen.findByText(/^g( \(|$)/);
    fireEvent.change(screen.getByDisplayValue("3600"), {
      target: { value: "7200" },
    });
    // The browser would refuse to send an invalid form.
    expect(name().form!.checkValidity()).toBe(true);
    fireEvent.submit(name().form!);
    await waitFor(() => expect(updateScope).toHaveBeenCalledTimes(1));
    const body = updateScope.mock.calls[0][1] as Record<string, unknown>;
    expect(body.lease_time).toBe(7200);
    expect(body).not.toHaveProperty("name");
  });

  it("still asks for a name when a scope is made", () => {
    open(undefined);
    expect(name().required).toBe(true);
  });
});
