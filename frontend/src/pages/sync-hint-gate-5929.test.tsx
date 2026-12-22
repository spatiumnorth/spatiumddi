/**
 * @vitest-environment jsdom
 *
 * Sync Now on a vCenter, a DDI mirror source and a UniFi controller takes a
 * superadmin, so only one is told to run a sync before there is anything to
 * read (#5929).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import type { ComponentType } from "react";

const h = vi.hoisted(() => ({ superadmin: false }));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const none = { total: 0, create: 0, exists: 0, differs: 0 };
  const answers: Record<string, unknown> = {
    "authApi.myPermissions": () => ({
      is_superadmin: h.superadmin,
      grants: [],
    }),
    "vsphereApi.listTargets": () => [
      { id: "v1", name: "vc-new", last_discovery: null },
    ],
    "ddiMirrorApi.list": () => [{ id: "d1", name: "grid-new" }],
    "ddiMirrorApi.rehearsal": () => ({
      target_id: "d1",
      synced_at: null,
      totals: none,
      kinds: {},
      total_items: 0,
      items: [],
    }),
  };
  answers["unifiApi.getDashboard"] = () => ({
    controller: {
      id: "u1",
      name: "uni-new",
      enabled: true,
      site_allowlist: [],
    },
    subnets: [],
    vlans: [],
    clients: [],
    client_count_total: 0,
  });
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
              const answer = answers[`${name}.${method}`] as () => unknown;
              return answer
                ? async () => answer()
                : () => new Promise(() => {});
            },
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

const { VspherePage } = await import("./vsphere/VspherePage");
const { DDIMirrorPage } = await import("./admin/DDIMirrorPage");
const { UnifiControllerDetailPage } =
  await import("./unifi/UnifiControllerDetailPage");

afterEach(cleanup);

async function openView(Page: ComponentType, button: string) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <Page />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  fireEvent.click(await screen.findByLabelText(button));
}

describe.each([
  [
    "vSphere Discovery",
    VspherePage,
    "Discovery",
    "No sync has completed yet. Use Sync Now, then reopen this view.",
    "No sync has completed yet. A superadmin can run a sync.",
  ],
  [
    "DDI mirror rehearsal",
    DDIMirrorPage,
    "Open grid-new",
    "Nothing is mirrored yet. Run a sync first.",
    "Nothing is mirrored yet. A superadmin can run a sync.",
  ],
])("%s before the first sync (#5929)", (_name, Page, button, mine, theirs) => {
  it("names who may sync to a reader who may not", async () => {
    h.superadmin = false;
    await openView(Page, button);
    expect(await screen.findByText(theirs)).toBeTruthy();
    expect(screen.queryByText(mine)).toBeNull();
  });

  it("tells a superadmin to sync", async () => {
    h.superadmin = true;
    await openView(Page, button);
    expect(await screen.findByText(mine)).toBeTruthy();
  });
});

describe("a UniFi controller's Subnets tab before the first sync (#5929)", () => {
  async function openSubnets() {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter initialEntries={["/unifi/u1"]}>
          <Routes>
            <Route path="/unifi/:id" element={<UnifiControllerDetailPage />} />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );
    fireEvent.click(await screen.findByText("Subnets (0)"));
  }

  it("names who may sync to a reader who may not", async () => {
    h.superadmin = false;
    await openSubnets();
    expect(
      await screen.findByText(
        "No subnets mirrored yet. A superadmin can run a sync.",
      ),
    ).toBeTruthy();
  });

  it("tells a superadmin to sync", async () => {
    h.superadmin = true;
    await openSubnets();
    expect(
      await screen.findByText("No subnets mirrored yet — try Sync Now."),
    ).toBeTruthy();
  });
});
