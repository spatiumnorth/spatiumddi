/**
 * @vitest-environment jsdom
 *
 * Refresh on a zone's page reads the sync state again, as its tooltip says
 * (#6557). It used to invalidate a key no query had.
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
import { MemoryRouter } from "react-router-dom";

import type { DNSServerGroup, DNSZone } from "@/lib/api";

const serverState = vi.fn(() => Promise.resolve({ servers: [] }));
const records = vi.fn(() => Promise.resolve({ items: [], total: 0, page: 1 }));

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
                : method === "getZoneServerState"
                  ? serverState
                  : method === "listRecords"
                    ? records
                    : pending,
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

const { ZoneDetailView } = await import("./DNSPage");

afterEach(cleanup);

describe("Refresh on a zone's page (#6557)", () => {
  it("reads the records and the sync state again", async () => {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <ZoneDetailView
            group={{ id: "grp-1", name: "g" } as DNSServerGroup}
            zone={
              {
                id: "zone-1",
                group_id: "grp-1",
                name: "sheet.test.",
                zone_type: "primary",
                kind: "forward",
              } as DNSZone
            }
            onDeleted={() => {}}
          />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    await screen.findByText(/No records yet/);
    expect(serverState).toHaveBeenCalledTimes(1);
    expect(records).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await waitFor(() => expect(records).toHaveBeenCalledTimes(2));
    expect(serverState).toHaveBeenCalledTimes(2);
  });
});
