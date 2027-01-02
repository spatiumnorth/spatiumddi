/**
 * @vitest-environment jsdom
 *
 * #6882 - the Sync DNS dialog and the banner say which reverse zones Apply
 * creates.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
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

const { DnsSyncModal, SubnetDetail } = await import("./IPAMPage");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
});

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

const ZONE = "0.1.10.in-addr.arpa.";

const ADDRESS = {
  id: "a",
  subnet_id: "sub-1",
  address: "10.1.0.5",
  status: "allocated",
  role: null,
  hostname: "web",
  fqdn: null,
  description: "",
  mac_address: null,
  tags: {},
  custom_fields: {},
  created_at: "2026-10-22T00:00:00Z",
  modified_at: "2026-10-22T00:00:00Z",
};

const MISSING = {
  ip_id: "a",
  ip_address: "10.1.0.5",
  hostname: "web",
  record_type: "A",
  expected_name: "web",
  expected_value: "10.1.0.5",
  zone_id: "z-1",
  zone_name: "corp.example.",
};

const preview = (missing: unknown[]) => ({
  subnet_id: "sub-1",
  forward_zone_id: "z-1",
  forward_zone_name: "corp.example.",
  reverse_zone_id: null,
  reverse_zone_name: null,
  reverse_zone_names: [],
  reverse_zones_to_create: [ZONE],
  missing,
  mismatched: [],
  stale: [],
});

const summary = (missing: number) => ({
  subnet_id: "sub-1",
  missing,
  mismatched: 0,
  stale: 0,
  blocked: 0,
  total: missing,
  has_drift: missing > 0,
  reverse_zones_to_create: missing ? [ZONE] : [],
});

function show(node: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{node}</MemoryRouter>
    </QueryClientProvider>,
  );
  return qc;
}

describe("Sync DNS and reverse zones (#6882)", () => {
  it.each(["subnet", "block", "space"] as const)(
    "names the zones Apply creates on a %s",
    async (kind) => {
      const read = () => Promise.resolve(preview([MISSING]));
      answers.ipamApi = {
        dnsSyncPreview: read,
        dnsSyncPreviewBlock: read,
        dnsSyncPreviewSpace: read,
      };
      show(
        <DnsSyncModal
          scope={{ kind, id: "x", label: "10.1.0.0/24" }}
          onClose={() => {}}
        />,
      );
      expect(await screen.findByText(/Apply first creates/)).toBeTruthy();
      expect(screen.getByTitle(ZONE)).toBeTruthy();
    },
  );

  it("promises nothing when there is nothing to apply", async () => {
    answers.ipamApi = { dnsSyncPreview: () => Promise.resolve(preview([])) };
    show(
      <DnsSyncModal
        scope={{ kind: "subnet", id: "x", label: "10.1.0.0/24" }}
        onClose={() => {}}
      />,
    );
    expect(await screen.findByText(/In sync/)).toBeTruthy();
    expect(screen.queryByText(/Apply first creates/)).toBeNull();
  });
  it("says so on the banner", async () => {
    answers.authApi = {
      myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
    };
    answers.ipamApi = {
      listAddresses: () => Promise.resolve([ADDRESS]),
      dnsSyncPreview: () => Promise.resolve(preview([MISSING])),
      dnsSyncSummary: () => Promise.resolve(summary(1)),
    };
    answers.dhcpApi = { listScopesBySubnet: () => Promise.resolve([]) };
    show(<SubnetDetail subnet={SUBNET} onSubnetEdited={() => {}} />);

    expect(await screen.findByText(/also creates reverse zone/)).toBeTruthy();
  });
});
