/**
 * @vitest-environment jsdom
 *
 * Diagnostics → Errors shows First seen / Last seen and keeps every
 * occurrence behind the expandable row (#5067).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const FIRST = "2026-12-01T10:00:00Z";
const LAST = "2026-12-09T15:30:00Z";
const listRow = {
  id: "e1",
  timestamp: FIRST,
  first_seen_at: FIRST,
  service: "api",
  kind: "unhandled_exception",
  route_or_task: "GET /x",
  exception_class: "builtins.RuntimeError",
  message: "boom",
  fingerprint: "f".repeat(64),
  occurrence_count: 60,
  last_seen_at: LAST,
  acknowledged_by: null,
  acknowledged_at: null,
  suppressed_until: null,
};

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    diagnosticsApi: {
      list: async () => [listRow],
      stats: async () => ({ total: 1, unacknowledged: 1, noisy_unacked: 1 }),
      get: async () => ({
        ...listRow,
        request_id: "req-9",
        traceback: "tb",
        context_json: {},
      }),
      occurrences: async () => ({
        items: [
          {
            id: "o2",
            occurred_at: LAST,
            request_id: "req-9",
            route_or_task: "GET /x",
          },
          {
            id: "o1",
            occurred_at: FIRST,
            request_id: "req-1",
            route_or_task: "GET /x",
          },
        ],
        total: 50,
        limit: 10,
        offset: 0,
      }),
    },
  };
});

import { DiagnosticsErrorsPage } from "./DiagnosticsErrorsPage";

afterEach(cleanup);

describe("Diagnostics errors occurrences (#5067)", () => {
  it("shows first and last seen, and the occurrences when expanded", async () => {
    render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <MemoryRouter>
          <DiagnosticsErrorsPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(
      await screen.findByRole("columnheader", { name: "First seen" }),
    ).toBeTruthy();
    expect(
      screen.getByRole("columnheader", { name: "Last seen" }),
    ).toBeTruthy();
    expect(screen.queryByRole("columnheader", { name: "When" })).toBeNull();
    expect(screen.getAllByText(new Date(FIRST).toLocaleString()).length).toBe(
      1,
    );
    expect(screen.getAllByText(new Date(LAST).toLocaleString()).length).toBe(1);

    fireEvent.click(screen.getByRole("button", { name: "Expand" }));
    expect(await screen.findByText("Occurrences (60)")).toBeTruthy();
    expect(await screen.findByText("req-1")).toBeTruthy();
    expect(screen.getByText(/10 older not kept/)).toBeTruthy();
    // The occurrence rows repeat the two times, so each now shows twice.
    expect(screen.getAllByText(new Date(LAST).toLocaleString()).length).toBe(2);
  });
});
