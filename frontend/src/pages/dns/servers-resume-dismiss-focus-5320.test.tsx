/**
 * @vitest-environment jsdom
 *
 * The "Resume failed" alert's Dismiss removes the alert it sits in; focus
 * goes to a control in the page, not the body (#5320).
 */
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { DNSServerGroup } from "@/lib/api";

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
    },
    dnsApi: {
      ...actual.dnsApi,
      listServers: () =>
        Promise.resolve([
          {
            id: "s1",
            group_id: "g1",
            name: "ns1",
            driver: "bind9",
            roles: [],
            host: "192.0.2.53",
            port: 53,
            is_primary: true,
            is_enabled: true,
            maintenance_mode: true,
            status: "active",
            removing: false,
          },
        ]),
      listZones: () => Promise.resolve([]),
      resumeServer: () =>
        Promise.reject({
          response: { status: 409, data: { detail: "Cannot resume now." } },
        }),
    },
  };
});

import { ServersTab } from "./DNSPage";

afterEach(cleanup);

describe("DNS Resume failed Dismiss (#5320)", () => {
  it("leaves focus inside the page when the alert goes", async () => {
    render(
      <main>
        <QueryClientProvider
          client={
            new QueryClient({ defaultOptions: { queries: { retry: false } } })
          }
        >
          <MemoryRouter>
            <ServersTab group={{ id: "g1" } as DNSServerGroup} />
          </MemoryRouter>
        </QueryClientProvider>
      </main>,
    );
    const user = userEvent.setup();
    await screen.findByText("ns1");
    await user.click(screen.getByRole("button", { name: /Resume/ }));
    await screen.findByText(/Cannot resume now/);
    const dismiss = screen.getByRole("button", { name: "Dismiss" });
    dismiss.focus();
    await user.keyboard("{Enter}");
    await waitFor(() =>
      expect(screen.queryByText(/Cannot resume now/)).toBeNull(),
    );
    expect(document.activeElement).not.toBe(document.body);
    expect(document.activeElement?.closest("main")).not.toBeNull();
  });
});
