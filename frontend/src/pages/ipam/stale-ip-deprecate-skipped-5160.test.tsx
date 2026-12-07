/**
 * @vitest-environment jsdom
 *
 * "Deprecate all N" for an address-set delegate (#5160): the server counts
 * every row of the filter it left, including rows of subnets the caller
 * cannot write and rows it may not read, in ``skipped_count``, and the
 * result line says how many were skipped and how many were outside the
 * caller's write permission, so deprecated plus skipped reaches N.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from "@testing-library/react";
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

const { StaleIPReportPage } = await import("./StaleIPReportPage");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
});

const ENTRY = {
  id: "ip-1",
  address: "10.9.0.5",
  subnet_id: "sn-1",
  subnet_network: "10.9.0.0/24",
  space_id: "sp-1",
  hostname: "stale-host",
  status: "allocated",
  last_seen_at: null,
  last_seen_method: null,
  days_stale: null,
};

type Grants = [string, string][] | "superadmin";

async function open(grants: Grants, deprecate?: Answer) {
  answers.authApi = {
    myPermissions: () =>
      Promise.resolve(
        grants === "superadmin"
          ? { is_superadmin: true, grants: [] }
          : {
              is_superadmin: false,
              grants: grants.map(([action, resource_type]) => ({
                action,
                resource_type,
                resource_id: null,
              })),
            },
      ),
  };
  answers.ipamApi = {
    listSpaces: () => Promise.resolve([]),
    getStaleIPs: () => Promise.resolve({ total: 1, entries: [ENTRY] }),
    ...(deprecate ? { deprecateStaleIPs: deprecate } : {}),
  };
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <StaleIPReportPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  await screen.findByText("10.9.0.5");
  await act(async () => {
    await new Promise((r) => setTimeout(r, 50));
  });
}

const deprecateAll = () =>
  screen.getByRole("button", { name: /Deprecate all 1/ }) as HTMLButtonElement;

describe("Stale IPs Deprecate all result (#5160)", () => {
  it("counts every skipped row and says how many were not permitted", async () => {
    await open(
      [
        ["read", "*"],
        ["write", "address_set"],
      ],
      () =>
        Promise.resolve({
          batch_id: "b-1",
          deprecated_count: 1,
          // Only the row the caller may read is named; the count is whole.
          skipped: ["ip-2"],
          skipped_count: 6,
          skipped_not_permitted: 5,
          capped: false,
        }),
    );
    fireEvent.click(deprecateAll());
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(
      within(dialog).getByRole("button", { name: /Deprecate all 1/ }),
    );
    expect(
      await screen.findByText(
        /Deprecated 1 IP\(s\), skipped 6 \(5 outside your write permission\)\./,
      ),
    ).toBeTruthy();
  });

  it("falls back to the named rows when the count is absent", async () => {
    await open("superadmin", () =>
      Promise.resolve({
        batch_id: "b-1",
        deprecated_count: 0,
        skipped: ["ip-1"],
        capped: false,
      }),
    );
    fireEvent.click(deprecateAll());
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(
      within(dialog).getByRole("button", { name: /Deprecate all 1/ }),
    );
    expect(
      await screen.findByText(/Deprecated 0 IP\(s\), skipped 1\./),
    ).toBeTruthy();
  });
});
