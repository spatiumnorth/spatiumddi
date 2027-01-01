/**
 * @vitest-environment jsdom
 *
 * #7436 — the group's Sync with Servers says which records it repaired, for
 * zones that had no error too.
 */
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it } from "vitest";
import {
  syncJobToGroupResult,
  type DNSServerGroup,
  type DNSSyncJob,
} from "@/lib/api";
import { SyncWithServersResultModal } from "./DNSPage";

afterEach(cleanup);

const group = { id: "g1", name: "win" } as unknown as DNSServerGroup;

function show(repaired: number) {
  const item = {
    zone: "corp.example.com",
    imported: 0,
    repaired,
    pushed: 0,
    server_records: 7,
    push_errors: [],
    error: null,
  };
  const job = {
    status: "succeeded",
    servers_total: 1,
    total_imported: 0,
    total_pushed: 0,
    total_queued: 0,
    total_push_errors: 0,
    total_repaired: repaired,
    result: {
      servers_succeeded: 1,
      servers: [
        {
          server_id: "s1",
          server_name: "dc1",
          driver: "windows_dns",
          result: {
            zones_attempted: 1,
            zones_imported: [],
            zones_skipped_system: [],
            zones_pushed_to_server: [],
            zones_push_to_server_errors: [],
            failed_items: [],
            failed_items_total: 0,
            repaired_items: repaired ? [item] : [],
          },
        },
      ],
    },
  } as unknown as DNSSyncJob;
  render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter>
        <SyncWithServersResultModal
          group={group}
          result={syncJobToGroupResult(job)}
          error={null}
          onClose={() => {}}
        />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("Sync with servers repaired records", () => {
  it("shows the total and the zone's line, opened", () => {
    show(2);
    expect(screen.getByText("Records repaired")).toBeTruthy();
    const cell = screen.getByText("2 repaired");
    expect(cell.closest("details")?.open).toBe(true);
    expect(screen.getByText("corp.example.com")).toBeTruthy();
  });

  it("says nothing about repairs when there were none", () => {
    show(0);
    expect(screen.queryByText("Records repaired")).toBeNull();
    expect(screen.queryByText("corp.example.com")).toBeNull();
  });
});
