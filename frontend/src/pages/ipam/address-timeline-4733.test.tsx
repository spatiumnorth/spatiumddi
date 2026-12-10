/**
 * @vitest-environment jsdom
 *
 * #4733 — the address timeline lists events newest first with a source badge,
 * offers only the sources the server says the caller may read, and pages
 * with the server's cursor.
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
import type { IPAddress, TimelinePage } from "@/lib/api";

const getTimeline = vi.fn();
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    ipamApi: {
      ...actual.ipamApi,
      getTimeline: (...a: unknown[]) => getTimeline(...a),
      exportTimeline: vi.fn(),
    },
  };
});

const { AddressTimelineModal } =
  await import("@/pages/ipam/AddressTimelineModal");

afterEach(() => {
  cleanup();
  getTimeline.mockReset();
});

const addr = { id: "a-1", address: "10.0.0.5" } as unknown as IPAddress;

function ev(id: string, title: string, source: string) {
  return {
    id,
    timestamp: "2026-05-01T12:00:00Z",
    source,
    kind: "k",
    title,
    actor: source === "dns" ? "bob" : null,
    detail: {},
    link: null,
  };
}

function open() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <AddressTimelineModal address={addr} onClose={() => {}} />
    </QueryClientProvider>,
  );
}

describe("AddressTimelineModal", () => {
  it("shows events with badges, only the readable sources, and pages on", async () => {
    getTimeline.mockImplementation((_id: string, q: { cursor?: string }) =>
      Promise.resolve(
        q.cursor
          ? ({
              items: [ev("e3", "Lease granted", "dhcp")],
              next_cursor: null,
              sources_available: ["ipam", "dns"],
            } as TimelinePage)
          : ({
              items: [
                ev("e1", "DNS record create", "dns"),
                ev("e2", "MAC seen", "discovery"),
              ],
              next_cursor: "c1",
              sources_available: ["ipam", "dns"],
            } as TimelinePage),
      ),
    );
    open();
    await waitFor(() =>
      expect(screen.getByText("DNS record create")).toBeTruthy(),
    );
    expect(screen.getByText("bob")).toBeTruthy();
    // Only the sources the server offered get a filter button.
    expect(screen.getByRole("button", { name: "IPAM" })).toBeTruthy();
    expect(screen.queryByRole("button", { name: "DHCP" })).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Load older" }));
    await waitFor(() => expect(screen.getByText("Lease granted")).toBeTruthy());
    expect(getTimeline).toHaveBeenLastCalledWith(
      "a-1",
      expect.objectContaining({ cursor: "c1" }),
    );

    fireEvent.click(screen.getByRole("button", { name: "DNS" }));
    await waitFor(() =>
      expect(getTimeline).toHaveBeenLastCalledWith(
        "a-1",
        expect.objectContaining({ source: ["dns"] }),
      ),
    );
  });

  it("says so when nothing is recorded", async () => {
    getTimeline.mockResolvedValue({
      items: [],
      next_cursor: null,
      sources_available: ["ipam"],
    });
    open();
    await waitFor(() =>
      expect(screen.getByText(/Nothing recorded/)).toBeTruthy(),
    );
  });
});
