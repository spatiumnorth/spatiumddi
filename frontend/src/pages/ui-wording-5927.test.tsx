/**
 * @vitest-environment jsdom
 *
 * Held space draws as held on a block's allocation map, and Sync DNS does not
 * read plain "In sync" while a subnet's PTRs are not written (#5927).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { ReactNode } from "react";
import type { IPBlock } from "@/lib/api";

type Answer = (...args: unknown[]) => unknown;
const answers: Record<string, Record<string, Answer>> = {};
function answer(api: string, method: string, value: unknown) {
  (answers[api] ??= {})[method] = () => Promise.resolve(value);
}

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

let treemapData: { network: string; kind: string; size: number }[] = [];
vi.mock("recharts", async () => ({
  ...(await vi.importActual<typeof import("recharts")>("recharts")),
  ResponsiveContainer: ({ children }: { children: ReactNode }) => (
    <div>{children}</div>
  ),
  Tooltip: () => null,
  Treemap: ({ data }: { data: typeof treemapData }) => {
    treemapData = data;
    return null;
  },
}));

const { FreeSpaceBand } = await import("@/components/ipam/FreeSpaceBand");
const { FreeSpaceTreemap } = await import("@/components/ipam/FreeSpaceTreemap");
const { DnsSyncModal, SyncAllModal } = await import("./ipam/IPAMPage");

afterEach(() => {
  cleanup();
  treemapData = [];
  for (const name of Object.keys(answers)) delete answers[name];
});

function open(ui: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

const block = { id: "b", space_id: "sp", network: "10.0.0.0/24" } as IPBlock;
// Made on a wider block, so it covers all of this one.
const hold = { network: "10.0.0.0/22", reason: "Falcon", status: "active" };

describe("held space on the allocation map (#5927)", () => {
  it("the band draws a fully held block as held", async () => {
    answer("ipamApi", "blockFreeSpace", []);
    answer("subnetHoldsApi", "list", [hold]);
    open(
      <FreeSpaceBand
        block={block}
        directSubnets={[]}
        childBlocks={[]}
        onSelectFree={() => {}}
      />,
    );
    const seg = await screen.findByLabelText("Held 10.0.0.0/24 (Falcon)");
    expect(seg.style.width).toBe("100%");
    expect(screen.getByText("Held")).toBeTruthy();
  });

  it("the treemap has a held cell", async () => {
    answer("ipamApi", "blockFreeSpace", []);
    answer("subnetHoldsApi", "list", [hold]);
    open(
      <FreeSpaceTreemap block={block} directSubnets={[]} childBlocks={[]} />,
    );
    await waitFor(() =>
      expect(treemapData.map((c) => [c.kind, c.network])).toEqual([
        ["held", "10.0.0.0/24"],
      ]),
    );
  });
});

const REASON = "No reverse zone covers this subnet, so no PTR is written.";

describe("Sync DNS status beside a skipped reverse zone (#5927)", () => {
  it("the subnet's Sync DNS does not draw a plain In sync", async () => {
    answer("ipamApi", "dnsSyncPreview", {
      subnet_id: "sn-1",
      forward_zone_id: "z-1",
      forward_zone_name: "corp.example.",
      reverse_zone_id: null,
      reverse_zone_name: null,
      reverse_zone_names: [],
      reverse_zone_skipped_reason: REASON,
      missing: [],
      mismatched: [],
      stale: [],
    });
    open(
      <DnsSyncModal
        scope={{ kind: "subnet", id: "sn-1", label: "10.1.0.0/24" }}
        onClose={() => {}}
      />,
    );
    await screen.findByText(/No drift in the records checked/);
    expect(screen.queryByText(/In sync/)).toBeNull();
  });

  it("Sync All gives the reason instead of a plain In sync", async () => {
    answer("ipamApi", "dnsSyncSummary", {
      subnet_id: "sn-1",
      missing: 0,
      mismatched: 0,
      stale: 0,
      total: 0,
      has_drift: false,
      reverse_zone_skipped_reason: REASON,
    });
    answer("dhcpApi", "listScopesBySubnet", []);
    open(
      <SyncAllModal
        subnet={{ id: "sn-1", network: "10.1.0.0/24" } as never}
        onOpenDnsDetails={() => {}}
        onClose={() => {}}
      />,
    );
    await screen.findByText(new RegExp(REASON));
    expect(screen.queryByText(/In sync/)).toBeNull();
  });
});
