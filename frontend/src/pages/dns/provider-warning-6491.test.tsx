/**
 * @vitest-environment jsdom
 *
 * #6491 — Add Record says when the group's DNS provider did not take the
 * record, instead of closing as if it were published.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const onClose = vi.fn();

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    dnsApi: {
      ...actual.dnsApi,
      listViews: async () => [],
      listZones: async () => [{ id: "z1", view_id: null }],
      listGroups: async () => [],
      createRecord: async () => ({
        provider_warning:
          "DNS provider did not accept this change yet; it is scheduled for retry: REFUSED.",
      }),
    },
  };
});

afterEach(cleanup);

describe("a record the DNS provider did not take (#6491)", () => {
  it("keeps Add Record open and says so", async () => {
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
      target: { value: "added" },
    });
    fireEvent.change(screen.getByLabelText("Value"), {
      target: { value: "192.0.2.21" },
    });
    fireEvent.submit(screen.getByLabelText("Value").closest("form")!);
    const said = await screen.findByTestId("provider-warning");
    expect(said.textContent).toContain("The record is saved.");
    expect(said.textContent).toContain("REFUSED");
    expect(onClose).not.toHaveBeenCalled();
  });
});
