/** @vitest-environment jsdom */
// #4625 — the BMP router list and its Add dialog.
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { lookingGlassApi } from "@/lib/api";
import { BMPRouters } from "./BMPRouters";

vi.mock("@/hooks/usePermissions", () => ({
  usePermissions: () => ({ can: () => true }),
  permissionGate: () => ({}),
}));

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

function show() {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  render(
    <QueryClientProvider client={client}>
      <BMPRouters
        collectors={[{ id: "co-1", name: "lg1", status: "online" } as never]}
      />
    </QueryClientProvider>,
  );
}

describe("BMP routers", () => {
  it("shows state, tables and the last error", async () => {
    vi.spyOn(lookingGlassApi, "listBmpRouters").mockResolvedValue([
      {
        id: "r1",
        name: "edge1",
        collector_id: "co-1",
        source_address: "192.0.2.10",
        enabled: true,
        views: ["loc_rib", "post_policy"],
        max_routes: 1000,
        state: "disconnected",
        route_count: 12,
        last_error: "connection closed by the router",
        sys_name: null,
      } as never,
    ]);
    show();
    await screen.findByText("edge1");
    expect(screen.getByText("Disconnected")).toBeTruthy();
    expect(screen.getByText("Post-policy, Loc-RIB")).toBeTruthy();
    expect(screen.getByText("connection closed by the router")).toBeTruthy();
  });

  it("says when no router is configured", async () => {
    vi.spyOn(lookingGlassApi, "listBmpRouters").mockResolvedValue([]);
    show();
    expect(screen.getByText("Loading BMP routers…")).toBeTruthy();
    await screen.findByText(/No BMP routers\./);
  });

  it("sends the address and the default tables", async () => {
    vi.spyOn(lookingGlassApi, "listBmpRouters").mockResolvedValue([]);
    const create = vi
      .spyOn(lookingGlassApi, "createBmpRouter")
      .mockResolvedValue({} as never);
    show();
    fireEvent.click(screen.getByRole("button", { name: /add bmp router/i }));
    fireEvent.change(screen.getByPlaceholderText("edge-rtr1"), {
      target: { value: " edge1 " },
    });
    fireEvent.change(screen.getByPlaceholderText("192.0.2.10"), {
      target: { value: "192.0.2.10" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add" }));
    await vi.waitFor(() => expect(create).toHaveBeenCalled());
    expect(create.mock.calls[0][0]).toMatchObject({
      name: "edge1",
      collector_id: "co-1",
      source_address: "192.0.2.10",
      views: ["post_policy", "loc_rib"],
      max_routes: 500000,
    });
  });
});
