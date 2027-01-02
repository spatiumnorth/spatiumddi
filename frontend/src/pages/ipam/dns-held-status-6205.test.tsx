/**
 * @vitest-environment jsdom
 *
 * The address list, the line above it and Sync All agree with the Sync DNS
 * dialog about a name a CNAME holds (#6205), instead of "in sync".
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { Subnet } from "@/lib/api";

type Answer = (...args: unknown[]) => unknown;
const answers: Record<string, Record<string, Answer>> = {};

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const pending = () => new Promise(() => {});
  const stubs = Object.fromEntries(
    Object.entries(actual)
      .filter(([name, v]) => name.endsWith("Api") && typeof v === "object")
      .map(([name]) => [
        name,
        new Proxy(
          {},
          {
            get: (_t, method) =>
              typeof method === "symbol"
                ? undefined
                : (...args: unknown[]) =>
                    (answers[name]?.[method] ?? pending)(...args),
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({
    modules: [],
    ready: true,
    isLoading: false,
    isError: false,
    refetch: () => {},
    enabled: () => true,
  }),
}));

const { SubnetDetail, SyncAllModal } = await import("./IPAMPage");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
});

const REASON =
  "held.corp.example holds a CNAME, so no A record can be published there. " +
  "Delete the CNAME, or rename the address.";

const SUBNET = {
  id: "sub-1",
  space_id: "sp-1",
  block_id: "blk-1",
  network: "10.1.0.0/24",
  name: "lab",
  total_ips: 254,
  allocated_ips: 1,
  utilization_percent: 1,
  dns_group_ids: [],
} as unknown as Subnet;

const SUMMARY = {
  subnet_id: "sub-1",
  missing: 0,
  mismatched: 0,
  stale: 0,
  blocked: 1,
  total: 1,
  has_drift: true,
};

function show(node: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{node}</MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("an address whose name a CNAME holds (#6205)", () => {
  it("reads as out of sync in the list and on the line above it", async () => {
    answers.authApi = {
      myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
    };
    answers.ipamApi = {
      listAddresses: () =>
        Promise.resolve([
          {
            id: "a",
            subnet_id: "sub-1",
            address: "10.1.0.5",
            status: "allocated",
            role: null,
            hostname: "held",
            fqdn: null,
            description: "",
            mac_address: null,
            tags: {},
            custom_fields: {},
            created_at: "2026-10-22T00:00:00Z",
            modified_at: "2026-10-22T00:00:00Z",
          },
        ]),
      dnsSyncPreview: () =>
        Promise.resolve({
          subnet_id: "sub-1",
          forward_zone_id: "z-1",
          forward_zone_name: "corp.example.",
          reverse_zone_id: null,
          reverse_zone_name: null,
          reverse_zone_names: [],
          missing: [],
          mismatched: [],
          stale: [],
          blocked: [{ ip_id: "a", zone_id: "z-1", reason: REASON }],
        }),
      dnsSyncSummary: () => Promise.resolve(SUMMARY),
    };
    answers.dhcpApi = { listScopesBySubnet: () => Promise.resolve([]) };
    show(<SubnetDetail subnet={SUBNET} onSubnetEdited={() => {}} />);

    expect(await screen.findByTitle(REASON)).toBeTruthy();
    expect(screen.queryByTitle("DNS records match IPAM")).toBeNull();
    expect(await screen.findByText(/1 held by a CNAME/)).toBeTruthy();
  });

  it("is counted by Sync All, which offers the review", async () => {
    answers.ipamApi = { dnsSyncSummary: () => Promise.resolve(SUMMARY) };
    answers.dhcpApi = { listScopesBySubnet: () => Promise.resolve([]) };
    show(
      <SyncAllModal
        subnet={SUBNET}
        onOpenDnsDetails={() => {}}
        onClose={() => {}}
      />,
    );

    expect(await screen.findByText(/1 held by a CNAME/)).toBeTruthy();
    expect(screen.queryByText(/In sync/)).toBeNull();
    await waitFor(() =>
      expect(
        screen
          .getByRole("button", { name: /Review DNS changes/ })
          .hasAttribute("disabled"),
      ).toBe(false),
    );
  });
});
