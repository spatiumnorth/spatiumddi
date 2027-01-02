/**
 * @vitest-environment jsdom
 *
 * A search that matches no record says so (#6556). Both record lists used to
 * read as if the zone or the group had no records at all.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { ReactNode } from "react";

import type { DNSServerGroup, DNSZone } from "@/lib/api";

const list = (_a: unknown, ...rest: unknown[]) => {
  const params = rest[rest.length - 1] as { search?: string };
  const items = params.search
    ? []
    : [
        {
          id: "rec-1",
          zone_id: "zone-1",
          zone_name: "sheet.test.",
          view_id: null,
          name: "www",
          fqdn: "www.sheet.test.",
          record_type: "A",
          value: "192.0.2.1",
          ttl: null,
        },
      ];
  return Promise.resolve({ items, total: items.length, page: 1 });
};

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
                    method === "listRecords" || method === "listGroupRecords"
                      ? list(args[0], ...args.slice(1))
                      : pending(),
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

const { RecordsTab, ZoneDetailView } = await import("./DNSPage");

afterEach(cleanup);

const GROUP = { id: "grp-1", name: "g" } as DNSServerGroup;
const ZONE = {
  id: "zone-1",
  group_id: "grp-1",
  name: "sheet.test.",
  zone_type: "primary",
  kind: "forward",
} as DNSZone;

function show(ui: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

async function searchForNothing() {
  await screen.findByText("192.0.2.1");
  fireEvent.change(screen.getByPlaceholderText(/Search name/), {
    target: { value: "nothing-like-this" },
  });
  await screen.findByText("No records match the search.");
  expect(screen.queryByText(/No records yet/)).toBeNull();
  expect(screen.queryByText("No records in this group yet.")).toBeNull();
}

describe("a search that matches no record (#6556)", () => {
  it("is said on a zone's page", async () => {
    show(<ZoneDetailView group={GROUP} zone={ZONE} onDeleted={() => {}} />);
    await searchForNothing();
  });

  it("is said on the group's Records tab", async () => {
    show(<RecordsTab group={GROUP} onSelectZone={() => {}} />);
    await searchForNothing();
  });
});
