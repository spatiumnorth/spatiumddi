/**
 * @vitest-environment jsdom
 *
 * The Simulate tab's "Clear" removes itself with the selection; focus goes
 * to a control in the page, not the body (#5320).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes } from "react-router-dom";

const OVERLAY = {
  id: "o1",
  name: "Branch mesh",
  kind: "sdwan",
  customer_id: null,
  vendor: null,
  encryption_profile: null,
  default_path_strategy: "active_backup",
  status: "building",
  notes: "",
  site_count: 0,
  policy_count: 0,
};
const CIRCUIT = { id: "c1", name: "Circuit one", transport_class: "mpls" };

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const pending = () => new Promise(() => {});
  const stubs = Object.fromEntries(
    Object.entries(actual)
      .filter(([name, v]) => name.endsWith("Api") && typeof v === "object")
      .map(([name]) => [
        name,
        new Proxy(
          {},
          {
            get: (_t, method) => {
              if (typeof method === "symbol") return undefined;
              if (name === "overlaysApi" && method === "get")
                return async () => OVERLAY;
              if (name === "overlaysApi" && method === "listSites")
                return async () => [{ id: "s1", preferred_circuits: ["c1"] }];
              if (name === "circuitsApi" && method === "list")
                return async () => ({ items: [CIRCUIT], total: 1 });
              if (name === "authApi" && method === "myPermissions")
                return async () => ({ is_superadmin: true, grants: [] });
              return pending;
            },
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

const { OverlayDetailPage } = await import("./OverlayDetailPage");

afterEach(cleanup);

describe("Overlay Simulate Clear (#5320)", () => {
  it("leaves focus inside the page when Clear removes itself", async () => {
    render(
      <main>
        <QueryClientProvider
          client={
            new QueryClient({ defaultOptions: { queries: { retry: false } } })
          }
        >
          <MemoryRouter initialEntries={["/network/overlays/o1"]}>
            <Routes>
              <Route
                path="/network/overlays/:id"
                element={<OverlayDetailPage />}
              />
            </Routes>
          </MemoryRouter>
        </QueryClientProvider>
      </main>,
    );
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: /Simulate/ }));
    await user.click(await screen.findByRole("checkbox"));
    const clear = await screen.findByRole("button", { name: "Clear" });
    clear.focus();
    await user.keyboard("{Enter}");
    await waitFor(() =>
      expect(screen.queryByRole("button", { name: "Clear" })).toBeNull(),
    );
    expect(document.activeElement).not.toBe(document.body);
    expect(document.activeElement?.closest("main")).not.toBeNull();
  });
});
