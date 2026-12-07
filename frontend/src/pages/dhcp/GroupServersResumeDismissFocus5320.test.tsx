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
import type { DHCPServer } from "@/lib/api";

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
    },
    dhcpApi: {
      ...actual.dhcpApi,
      resumeServer: () =>
        Promise.reject({
          response: { status: 409, data: { detail: "Cannot resume now." } },
        }),
    },
  };
});

import { GroupServersList } from "./DHCPPage";

afterEach(cleanup);

const SERVER = {
  id: "s1",
  server_group_id: "g1",
  name: "kea1",
  description: "",
  driver: "kea",
  host: "192.0.2.67",
  port: 67,
  roles: [],
  status: "active",
  maintenance_mode: true,
  last_seen_ip: null,
  agent_last_seen: null,
  agent_registered: true,
  agent_approved: true,
} as unknown as DHCPServer;

describe("DHCP Resume failed Dismiss (#5320)", () => {
  it("leaves focus inside the page when the alert goes", async () => {
    render(
      <main>
        <QueryClientProvider
          client={
            new QueryClient({ defaultOptions: { queries: { retry: false } } })
          }
        >
          <MemoryRouter>
            <GroupServersList
              servers={[SERVER]}
              onAddServer={() => {}}
              onSelectServer={() => {}}
              onEditServer={() => {}}
              onDeleteServer={() => {}}
            />
          </MemoryRouter>
        </QueryClientProvider>
      </main>,
    );
    const user = userEvent.setup();
    await screen.findByText("kea1");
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
