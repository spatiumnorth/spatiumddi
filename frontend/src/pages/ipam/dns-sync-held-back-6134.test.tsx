/**
 * @vitest-environment jsdom
 *
 * #6134: Sync DNS says which free addresses it does not publish, and the bulk
 * delete confirm totals the DNS aliases that leave with the addresses (#6135).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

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

const { BulkDeleteAddressesModal, DnsSyncModal, SyncAllModal } =
  await import("./IPAMPage");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
});

function wrap(node: React.ReactNode) {
  render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter>{node}</MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("Sync DNS held-back addresses (#6134)", () => {
  it("lists them with no checkbox and says whether they answer", async () => {
    answers.ipamApi = {
      dnsSyncPreview: () =>
        Promise.resolve({
          subnet_id: "sn-1",
          forward_zone_id: "z-1",
          forward_zone_name: "corp.example.",
          reverse_zone_id: null,
          reverse_zone_name: null,
          missing: [],
          mismatched: [],
          stale: [],
          held_back: [
            {
              ip_id: "ip-1",
              ip_address: "10.1.0.5",
              hostname: "gone",
              published: true,
            },
            {
              ip_id: "ip-2",
              ip_address: "10.1.0.6",
              hostname: "old",
              published: false,
            },
          ],
        }),
    };
    wrap(
      <DnsSyncModal
        scope={{ kind: "subnet", id: "sn-1", label: "10.1.0.0/24" }}
        onClose={() => {}}
      />,
    );
    const row = await screen.findByText("10.1.0.5 (gone)");
    expect(row.closest("li")?.textContent).toContain("Records still answer");
    expect(
      screen.getByText("10.1.0.6 (old)").closest("li")?.textContent,
    ).toContain("No records");
    expect(screen.queryByRole("checkbox")).toBeNull();
    // Nothing is missing, but the dialog must not read as all published.
    expect(screen.queryByText(/In sync/)).toBeNull();
  });
});

describe("Sync All with held-back addresses (#6134)", () => {
  it("counts them and draws no green In sync", async () => {
    answers.ipamApi = {
      dnsSyncSummary: () =>
        Promise.resolve({
          subnet_id: "sn-1",
          missing: 0,
          mismatched: 0,
          stale: 0,
          total: 0,
          has_drift: false,
          held_back: 2,
        }),
    };
    answers.dhcpApi = { listScopesBySubnet: () => Promise.resolve([]) };
    wrap(
      <SyncAllModal
        subnet={{ id: "sn-1", network: "10.1.0.0/24" } as never}
        onOpenDnsDetails={() => {}}
        onClose={() => {}}
      />,
    );
    await screen.findByText(/2 free addresses still carry/);
    expect(screen.queryByText(/In sync/)).toBeNull();
  });
});

describe("Bulk delete aliases (#6135)", () => {
  it("totals the aliases past the capped list", () => {
    const rows = Array.from({ length: 7 }, (_, i) => ({
      id: `i${i}`,
      address: `10.0.0.${i + 1}`,
      alias_count: 1,
    }));
    wrap(
      <BulkDeleteAddressesModal
        ipIds={rows.map((r) => r.id)}
        addresses={rows}
        onClose={() => {}}
        onDone={() => {}}
      />,
    );
    expect(
      screen.getByText("7 DNS aliases of these addresses leave DNS with them."),
    ).toBeTruthy();
  });
});
