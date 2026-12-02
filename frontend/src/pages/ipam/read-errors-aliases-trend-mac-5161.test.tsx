/**
 * @vitest-environment jsdom
 *
 * #5161: a failed read behind a subnet's Aliases and Trend tabs and an
 * address's MAC history is said (role="alert"), not drawn as empty. A real
 * empty answer still says so.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { ReactNode } from "react";

type Answer = (...args: unknown[]) => unknown;
const answers: Record<string, Record<string, Answer>> = {};
function answer(api: string, method: string, fn: Answer) {
  (answers[api] ??= {})[method] = fn;
}
const fails = () => Promise.reject(new Error("network down"));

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

const { AliasesSubnetPanel, MacHistoryModal } = await import("./IPAMPage");
const { SubnetUtilizationHistory } =
  await import("@/components/ipam/SubnetUtilizationHistory");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
});

function open(ui: ReactNode) {
  answer("authApi", "myPermissions", () =>
    Promise.resolve({ is_superadmin: true, grants: [] }),
  );
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

const cases: [string, string, string, () => ReactNode, string][] = [
  [
    "Aliases tab",
    "listSubnetAliases",
    "No aliases in this subnet.",
    () => <AliasesSubnetPanel subnetId="sub-1" />,
    "aliases",
  ],
  [
    "Trend tab",
    "getUtilizationHistory",
    "No utilization history yet.",
    () => <SubnetUtilizationHistory subnetId="sub-1" />,
    "utilization history",
  ],
  [
    "MAC history",
    "listMacHistory",
    "No MAC observations recorded for this IP yet.",
    () => (
      <MacHistoryModal
        address={{ id: "ip-1", address: "10.1.0.5" } as never}
        onClose={() => {}}
      />
    ),
    "MAC history",
  ],
];

describe.each(cases)("%s (#5161)", (_n, method, emptyText, ui, what) => {
  it("says the read failed, not that it is empty", async () => {
    answer("ipamApi", method, fails);
    open(ui());
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain(`Couldn't load ${what}`);
    expect(screen.queryByText(emptyText)).toBeNull();
  });

  it("a real empty answer still says so", async () => {
    answer("ipamApi", method, () => Promise.resolve([]));
    open(ui());
    expect(await screen.findByText(emptyText)).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
  });
});

// The Edit IP Address dialog lists the address's own aliases with the same
// "nothing here" sentence; a failed read there must not read as "No aliases."
// either, or the operator adds an alias that already exists.
const { EditAddressModal } = await import("./IPAMPage");

describe("Edit IP Address aliases (#5161)", () => {
  function openEdit(listAliases: Answer) {
    const addr = {
      id: "ip-1",
      subnet_id: "sub-1",
      address: "10.1.0.5",
      hostname: "host-a",
      description: "",
      mac_address: null,
      status: "allocated",
      custom_fields: {},
      tags: {},
    };
    answer("ipamApi", "getAddress", () => Promise.resolve(addr));
    answer("ipamApi", "listAliases", listAliases);
    open(<EditAddressModal address={addr as never} onClose={() => {}} />);
  }

  it("says the read failed, not that there are none", async () => {
    openEdit(fails);
    expect(await screen.findByText(/Couldn't load aliases/)).toBeTruthy();
    expect(screen.queryByText("No aliases.")).toBeNull();
  });

  it("a real empty answer still says so", async () => {
    openEdit(() => Promise.resolve([]));
    expect(await screen.findByText("No aliases.")).toBeTruthy();
    expect(screen.queryByText(/Couldn't load aliases/)).toBeNull();
  });
});
