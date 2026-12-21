/**
 * @vitest-environment jsdom
 *
 * #5337 — the group's Sync with Servers runs as a background job: the dialog
 * shows its progress while it runs and the end state when it finishes.
 */
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it } from "vitest";
import {
  isSyncJobFinished,
  syncJobToGroupResult,
  type DNSServerGroup,
  type DNSSyncJob,
} from "@/lib/api";
import { SyncWithServersResultModal } from "./DNSPage";

afterEach(cleanup);

const group = { id: "g1", name: "big" } as unknown as DNSServerGroup;

function job(over: Partial<DNSSyncJob> = {}): DNSSyncJob {
  return {
    job_id: "j1",
    kind: "group",
    group_id: "g1",
    server_id: null,
    status: "running",
    requested_by: "admin",
    created_at: "2026-12-04T06:29:37Z",
    started_at: "2026-12-04T06:29:38Z",
    finished_at: null,
    servers_total: 7,
    servers_done: 2,
    current_server: "ns3",
    zones_total: 20003,
    zones_done: 1200,
    zones_failed: 3,
    total_imported: 0,
    total_pushed: 0,
    total_queued: 0,
    total_push_errors: 0,
    error: null,
    result: null,
    ...over,
  };
}

function show(progress: DNSSyncJob | null) {
  render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter>
        <SyncWithServersResultModal
          group={group}
          result={null}
          error={null}
          syncing
          serverCount={7}
          progress={progress}
          onClose={() => {}}
        />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("Sync with servers job", () => {
  it("shows the zone being walked and the failures so far", () => {
    show(job());
    const line = screen.getByTestId("sync-progress").textContent ?? "";
    expect(line).toMatch(/Server ns3 \(3 of 7\)/);
    expect(line).toMatch(/zone 1,200 of 20,003, 3 failed/);
  });

  it("says a queued job is waiting for a worker", () => {
    show(job({ status: "queued", current_server: null }));
    expect(screen.getByTestId("sync-progress").textContent).toMatch(
      /Waiting for a worker/,
    );
  });

  it("maps a finished job to the dialog's result and keeps failed zones", () => {
    const done = job({
      status: "completed_with_errors",
      finished_at: "2026-12-04T06:40:00Z",
      total_pushed: 40,
      total_queued: 40,
      result: {
        servers_succeeded: 1,
        servers: [
          {
            server_id: "s1",
            server_name: "ns1",
            driver: "bind9",
            result: {
              zones_attempted: 2,
              zones_succeeded: 1,
              zones_failed: 1,
              total_imported: 0,
              total_pushed: 40,
              total_queued: 40,
              total_push_errors: 0,
              new_zones_on_server: [],
              zones_imported: ["new.example.com"],
              zones_skipped_system: [],
              zones_pushed_to_server: [],
              zones_push_to_server_errors: [],
              zones_on_server_count: 2,
              failed_items: [
                {
                  zone: "bad.example.com",
                  imported: 0,
                  pushed: 0,
                  server_records: 0,
                  push_errors: [],
                  error: "refused",
                },
              ],
              failed_items_total: 1,
            },
          },
        ],
      },
    });
    expect(isSyncJobFinished(done)).toBe(true);
    expect(isSyncJobFinished(job())).toBe(false);
    const r = syncJobToGroupResult(done);
    expect(r.servers_succeeded).toBe(1);
    expect(r.total_zones_imported).toBe(1);
    expect(r.items[0].result?.items[0].error).toBe("refused");
  });
});
