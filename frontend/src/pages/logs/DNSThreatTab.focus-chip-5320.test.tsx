/**
 * @vitest-environment jsdom
 *
 * Recent blocked lookups: the focused client's chip clears the filter and
 * removes itself; focus goes to the list it narrowed, not the body (#5320).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const offender = (ip: string) => ({
  client_ip: ip,
  hits: 5,
  distinct_names: 2,
  top_qname: "ads.example",
  last_seen: "2026-10-22T10:00:00Z",
  noisy: false,
});
const hit = (id: string) => ({
  id,
  server_id: "srv-1",
  server_name: "ns-live",
  ts: "2026-10-22T10:00:00Z",
  client_ip: "192.0.2.5",
  qname: `${id}.blocked.example`,
  trigger: "QNAME",
  policy: "NXDOMAIN",
  rpz_zone: "feed.rpz",
});

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      me: async () => ({ is_superadmin: true }),
      myPermissions: async () => ({ is_superadmin: true, grants: [] }),
    },
    dnsThreatApi: {
      listWindows: async () => [],
      summary: async () => ({
        has_data: true,
        windows_scored: 0,
        clients_seen: 0,
      }),
      listMutes: async () => [],
      rpzSummary: async () => ({
        has_data: true,
        blocked_hits: 2,
        clients_blocked: 1,
        distinct_names: 2,
        passthru_hits: 0,
      }),
      rpzClients: async () => [offender("192.0.2.5")],
      rpzHits: async () => [hit("a"), hit("b")],
    },
  };
});

import { DNSThreatTab } from "./DNSThreatTab";

beforeEach(() => sessionStorage.clear());
afterEach(cleanup);

describe("Recent blocked lookups client chip (#5320)", () => {
  it("leaves focus inside the page when the chip goes", async () => {
    render(
      <main>
        <QueryClientProvider
          client={
            new QueryClient({ defaultOptions: { queries: { retry: false } } })
          }
        >
          <MemoryRouter>
            <DNSThreatTab />
          </MemoryRouter>
        </QueryClientProvider>
      </main>,
    );
    const user = userEvent.setup();
    await user.click(await screen.findByRole("tab", { name: /RPZ hits/ }));
    await user.click(await screen.findByText("192.0.2.5"));
    await user.click(screen.getByRole("tab", { name: /Recent blocked/ }));
    const chip = await screen.findByRole("button", { name: /192\.0\.2\.5/ });
    await screen.findByText("a.blocked.example");
    chip.focus();
    await user.keyboard("{Enter}");
    await waitFor(() =>
      expect(screen.queryByRole("button", { name: /192\.0\.2\.5/ })).toBeNull(),
    );
    await waitFor(() => expect(document.activeElement).not.toBe(document.body));
    expect(document.activeElement?.closest("main")).not.toBeNull();
    // The list the chip narrowed.
    expect(document.activeElement?.tagName).toBe("TABLE");
    expect(document.activeElement?.textContent).toContain("a.blocked.example");
  });
});
