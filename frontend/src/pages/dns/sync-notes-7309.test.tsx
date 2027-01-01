/**
 * @vitest-environment jsdom
 *
 * #7309: a sync's notes are shown apart from its errors, and a result with
 * only notes does not read as failed, in the zone's and the group's dialog.
 */
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it } from "vitest";
import type { DNSServerGroup } from "@/lib/api";
import { SyncResultModal, SyncWithServersResultModal } from "./DNSPage";

afterEach(cleanup);

const NOTE = "@ TXT: two saved records";

describe("sync notes (#7309)", () => {
  it("shows them in the zone's result without an error", () => {
    render(
      <SyncResultModal
        zoneName="example.com."
        drivers={["google_dns"]}
        onClose={() => {}}
        result={{
          ok: true,
          server_records: 2,
          existing_in_db: 2,
          imported: 0,
          skipped_unsupported: 0,
          imported_records: [],
          push_candidates: 0,
          pushed: 0,
          pushed_records: [],
          push_errors: [],
          notes: [NOTE],
        }}
      />,
    );
    expect(screen.getByText(NOTE)).toBeTruthy();
    expect(screen.getByText("Notes (1)")).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.queryByText(/Push errors \(/)).toBeNull();
  });

  it("shows them in the group's result, opened and not failed", () => {
    const server = {
      zones_attempted: 1,
      zones_succeeded: 1,
      zones_failed: 0,
      total_imported: 0,
      total_pushed: 0,
      total_push_errors: 0,
      zones_on_server: [],
      new_zones_on_server: [],
      zones_imported: [],
      zones_skipped_system: [],
      zones_pushed_to_server: [],
      zones_push_to_server_errors: [],
      items: [],
      notes: [`example.com: ${NOTE}`],
      notes_total: 3,
    };
    render(
      <QueryClientProvider client={new QueryClient()}>
        <MemoryRouter>
          <SyncWithServersResultModal
            group={{ id: "g1", name: "cloud" } as unknown as DNSServerGroup}
            result={{
              servers_attempted: 1,
              servers_succeeded: 1,
              total_imported: 0,
              total_pushed: 0,
              total_push_errors: 0,
              total_zones_imported: 0,
              total_zones_pushed_to_server: 0,
              items: [
                {
                  server_id: "s1",
                  server_name: "google",
                  driver: "google_dns",
                  error: null,
                  result: server,
                },
              ],
            }}
            error={null}
            onClose={() => {}}
          />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(screen.getByText(`example.com: ${NOTE}`)).toBeTruthy();
    expect(screen.getByText("2 more are not listed.")).toBeTruthy();
    expect(document.querySelector("details")?.hasAttribute("open")).toBe(true);
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.queryByText(/\d+ failed/)).toBeNull();
  });
});
