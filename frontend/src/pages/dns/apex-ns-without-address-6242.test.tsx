/**
 * @vitest-environment jsdom
 *
 * #6242 — an apex NS with no address: the save says so, the zone page says
 * what is served, and a refused change is listed while it is retried.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

import { servedApexWords, type ZoneServing } from "./servedApexWords";
import { RefusedChanges } from "./ZoneWarnings";

const onClose = vi.fn();

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    dnsApi: {
      ...actual.dnsApi,
      listViews: async () => [],
      listZones: async () => [{ id: "z1", view_id: null }],
      createRecord: async () => ({
        zone_warning: "ns2.z.test. has no address",
      }),
    },
  };
});

afterEach(cleanup);

const apex = {
  ns: ["ns2.z.test."],
  source: "declared" as const,
  placeholder_glue_loopback: false,
  placeholder_reason: null,
  unaddressed_primary_ns: null,
  unaddressed_ns: ["ns2.z.test."],
};
const said = (serving: ZoneServing) =>
  servedApexWords(apex, "z.test", serving).unaddressed ?? "";

describe("apex NS with no address (#6242)", () => {
  it("says the zone is served from its last good copy when it is held", () => {
    const w = said([{ server_name: "a", held: "last_good" }]);
    expect(w).toContain("served from its last good copy");
    expect(w).not.toContain("never loaded");
  });

  it("says a zone never loaded is not served", () => {
    expect(said([{ server_name: "a", held: "not_served" }])).toContain(
      "not served: it was never loaded",
    );
  });

  it("says a running server still serves the zone without the change", () => {
    const w = said([
      {
        server_name: "a",
        held: null,
        refused_changes: [
          {
            name: "@",
            record_type: "NS",
            op: "create",
            error: "rcode=5",
            state: "pending",
          },
        ],
      },
      { server_name: "b", held: null },
    ]);
    expect(w).toContain("still serves the zone as it was before it (on a)");
    expect(w).not.toContain("nothing of it is served");
  });

  it("lists a refused change while it is retried", () => {
    render(
      <RefusedChanges
        servers={
          [
            {
              server_name: "a",
              refused_changes: [
                {
                  name: "@",
                  record_type: "NS",
                  op: "create",
                  error: "rcode=5",
                  state: "pending",
                },
              ],
            },
          ] as never
        }
      />,
    );
    expect(screen.getByRole("alert").textContent).toContain("rcode=5");
    expect(screen.getByRole("alert").textContent).toContain("It is retried.");
  });

  it("keeps the record dialog open on the save's warning", async () => {
    const { RecordModal } = await import("@/pages/dns/DNSPage");
    render(
      <QueryClientProvider client={new QueryClient()}>
        <MemoryRouter>
          <RecordModal
            groupId="g1"
            zoneId="z1"
            zoneName="z.test."
            onClose={onClose}
          />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    fireEvent.change(await screen.findByLabelText("Name (relative to zone)"), {
      target: { value: "@" },
    });
    fireEvent.change(screen.getByLabelText("Value"), {
      target: { value: "10.0.0.1" },
    });
    fireEvent.submit(screen.getByLabelText("Value").closest("form")!);
    expect((await screen.findByTestId("zone-warning")).textContent).toContain(
      "ns2.z.test. has no address",
    );
    expect(onClose).not.toHaveBeenCalled();
  });
});
