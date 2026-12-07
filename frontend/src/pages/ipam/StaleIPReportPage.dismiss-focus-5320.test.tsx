/**
 * @vitest-environment jsdom
 *
 * The deprecate result banner's "Dismiss" removes the banner it sits in;
 * focus goes to a control in the page, not the body (#5320).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return {
    ...actual,
    usePermissions: () => ({ can: () => true, hasAnyGrantFor: () => true }),
  };
});

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    ipamApi: {
      ...actual.ipamApi,
      listSpaces: () => Promise.resolve([]),
      getStaleIPs: () =>
        Promise.resolve({
          generated_at: "2026-12-03T00:00:00Z",
          stale_days: 90,
          include_never_seen: false,
          total: 1,
          limit: 100,
          offset: 0,
          entries: [
            {
              id: "ip-1",
              address: "192.0.2.10",
              status: "allocated",
              hostname: "old-host",
              mac_address: null,
              last_seen_at: "2026-06-01T00:00:00Z",
              last_seen_method: "ping",
              days_stale: 185,
              subnet_id: "sn-1",
              subnet_network: "192.0.2.0/24",
              subnet_name: "lab",
            },
          ],
        }),
      deprecateStaleIPs: () =>
        Promise.resolve({
          batch_id: "b1",
          deprecated_count: 1,
          skipped: [],
          capped: false,
        }),
    },
  };
});

const { StaleIPReportPage } = await import("./StaleIPReportPage");

afterEach(cleanup);

describe("Stale IPs result banner Dismiss (#5320)", () => {
  it("leaves focus inside the page when the banner goes", async () => {
    render(
      <main>
        <QueryClientProvider
          client={
            new QueryClient({ defaultOptions: { queries: { retry: false } } })
          }
        >
          <MemoryRouter>
            <StaleIPReportPage />
          </MemoryRouter>
        </QueryClientProvider>
      </main>,
    );
    const user = userEvent.setup();
    await screen.findByText("192.0.2.10");
    await user.click(screen.getByRole("button", { name: "Deprecate all 1" }));
    const dialog = await screen.findByRole("dialog");
    await user.click(
      within(dialog).getByRole("button", { name: "Deprecate all 1" }),
    );
    await screen.findByText(/Deprecated 1 IP\(s\)/);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    const dismiss = screen.getByRole("button", { name: "Dismiss" });
    dismiss.focus();
    await user.keyboard("{Enter}");
    await waitFor(() =>
      expect(screen.queryByText(/Deprecated 1 IP\(s\)/)).toBeNull(),
    );
    await waitFor(() => expect(document.activeElement).not.toBe(document.body));
    expect(document.activeElement?.closest("main")).not.toBeNull();
  });
});
