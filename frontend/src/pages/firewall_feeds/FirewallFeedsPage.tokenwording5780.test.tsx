/**
 * @vitest-environment jsdom
 *
 * The New firewall feed note and the "Feed created" dialog must not say the
 * token is shown only once: Reveal poll URL shows it again (#5780).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      myPermissions: async () => ({ is_superadmin: true, grants: [] }),
    },
    firewallFeedsApi: {
      ...actual.firewallFeedsApi,
      list: async () => [],
      create: async () => ({ token: "tok123", poll_path: "/p/x" }),
    },
  };
});

import { FirewallFeedsPage } from "./FirewallFeedsPage";

afterEach(cleanup);

describe("firewall feed token wording (#5780)", () => {
  it("does not claim the token is shown once, in either dialog", async () => {
    render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <MemoryRouter>
          <FirewallFeedsPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    const newBtns = await screen.findAllByRole("button", { name: /New feed/ });
    await waitFor(() =>
      expect((newBtns[0] as HTMLButtonElement).disabled).toBe(false),
    );
    fireEvent.click(newBtns[0]);
    const note = await screen.findByText(/serves the current SpatiumDDI-owned/);
    expect(note.textContent).not.toMatch(/shown once/i);
    expect(note.textContent).toMatch(/reveal/i);
    fireEvent.change(screen.getByPlaceholderText(/FortiGate quarantine/), {
      target: { value: "f" },
    });
    fireEvent.click(screen.getByRole("button", { name: /^Create/ }));
    const sub = await screen.findByText(/shown in full here/);
    expect(sub.textContent).not.toMatch(/only time/i);
    expect(sub.textContent).toMatch(/audited/);
  });
});
