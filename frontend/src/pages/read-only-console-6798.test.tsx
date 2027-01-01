/**
 * @vitest-environment jsdom
 *
 * What a user with few rights is told (#6798, #6799, #6800, #6803, #6807,
 * #6809). A refused read is not "there is none" or "not found", a button the
 * server would refuse is off, and each has its control: the reader who holds
 * the right, and the record or list that really is not there. Real
 * `usePermissions`.
 */

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes } from "react-router-dom";

type Answer = (...args: unknown[]) => unknown;
const answers: Record<string, Record<string, Answer>> = {};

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
            get: (_t, method) =>
              typeof method === "symbol"
                ? undefined
                : (...args: unknown[]) =>
                    (answers[name]?.[method] ?? pending)(...args),
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

vi.mock("@/hooks/useFeatureModules", () => {
  const modules = {
    modules: [],
    ready: true,
    isLoading: false,
    isError: false,
    refetch: () => {},
    enabled: () => true,
  };
  return { useFeatureModules: () => modules, useModuleOn: () => true };
});

const { ServicesPage } = await import("./network/ServicesPage");
const { LearnedRoutesTab } = await import("./network/LearnedRoutesTab");
const { MulticastReachabilityTab } =
  await import("./network/MulticastReachabilityTab");
const { VRFDetailPage } = await import("./vrfs/VRFDetailPage");
const { AsnDetailPage } = await import("./network/AsnDetailPage");
const { OverlayDetailPage } = await import("./network/OverlayDetailPage");
const { DeviceDetailView } = await import("./network/DeviceDetailView");
const { DomainDetailPage } = await import("./admin/DomainDetailPage");
const { SupportBundleSection } = await import("./admin/SupportBundleSection");
const { IPAMPage } = await import("./ipam/IPAMPage");
const { FreeSpaceBand } = await import("@/components/ipam/FreeSpaceBand");

afterEach(() => {
  cleanup();
  sessionStorage.clear();
  for (const name of Object.keys(answers)) delete answers[name];
});

function httpError(status: number, detail: string) {
  return () =>
    Promise.reject(
      Object.assign(new Error(`Request failed with status code ${status}`), {
        isAxiosError: true,
        response: { status, data: { detail } },
      }),
    );
}
const refused = httpError(403, "Permission denied");
const gone = httpError(404, "Not found");
const broken = httpError(500, "database unavailable");
const ok = (v: unknown) => () => Promise.resolve(v);

type G = [string, string];
function signInAs(grants: G[] | "superadmin") {
  answers.authApi = {
    myPermissions: ok(
      grants === "superadmin"
        ? { is_superadmin: true, grants: [] }
        : {
            is_superadmin: false,
            grants: grants.map(([action, resource_type]) => ({
              action,
              resource_type,
              resource_id: null,
            })),
          },
    ),
  };
}
const VIEWER: G[] = [["read", "*"]];

function show(ui: React.ReactElement, at = "/", path = "*") {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[at]}>
        <Routes>
          <Route path={path} element={ui} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("#6798 services that name one resource", () => {
  const at = "/network/services?resource_kind=dhcp_scope&resource_id=s1";

  it("a refused read is told as a refusal", async () => {
    signInAs([["read", "dhcp_scope"]]);
    answers.servicesApi = { byResource: refused };
    show(<ServicesPage />, at);
    await screen.findByText(/don't have permission to see services/i);
    expect(screen.queryByText(/No services reference/)).toBeNull();
  });

  it("a reader who gets an empty answer is told there are none", async () => {
    signInAs(VIEWER);
    answers.servicesApi = { byResource: ok([]) };
    show(<ServicesPage />, at);
    await screen.findByText("No services reference this DHCP scope.");
  });
});

describe("#6799 Looking Glass tabs", () => {
  const empty = { items: [], total: 0 };

  it("ASN Learned Routes says the refusal", async () => {
    answers.lookingGlassApi = { searchRoutes: refused };
    show(<LearnedRoutesTab asnNumber={64500} asnId="a1" />);
    await screen.findByText(/don't have permission to see BGP routes/);
    expect(screen.queryByText(/No routes with origin/)).toBeNull();
  });

  it("ASN Learned Routes says none to a reader", async () => {
    answers.lookingGlassApi = { searchRoutes: ok(empty) };
    show(<LearnedRoutesTab asnNumber={64500} asnId="a1" />);
    await screen.findByText(/No routes with origin AS64500/);
  });

  const openVrfRoutes = async (searchRoutes: Answer) => {
    signInAs(VIEWER);
    answers.vrfsApi = {
      get: ok({
        id: "v1",
        name: "blue",
        description: "",
        import_targets: [],
        export_targets: [],
        tags: {},
        custom_fields: {},
        space_count: 0,
        block_count: 0,
      }),
    };
    answers.ipamApi = { listSpaces: ok([]), listBlocks: ok([]) };
    answers.lookingGlassApi = { searchRoutes };
    show(<VRFDetailPage />, "/network/vrfs/v1", "/network/vrfs/:id");
    fireEvent.click(await screen.findByRole("tab", { name: /Routes/ }));
  };

  it("VRF Routes says the refusal", async () => {
    await openVrfRoutes(refused);
    await screen.findByText(/don't have permission to see BGP routes/);
    expect(screen.queryByText(/No BGP routes matched/)).toBeNull();
  });

  it("VRF Routes says none to a reader", async () => {
    await openVrfRoutes(ok(empty));
    await screen.findByText(/No BGP routes matched/);
  });

  it("Multicast draws no empty tables for a refused read", async () => {
    answers.lookingGlassApi = { getMulticastReachability: refused };
    show(<MulticastReachabilityTab />);
    await screen.findByText(/don't have permission to see reachability/);
    expect(screen.queryByText(/No sparse\/bidir PIM domains/)).toBeNull();
    expect(screen.queryByText(/No multicast groups with/)).toBeNull();
    expect(screen.queryByText(/\(0\)/)).toBeNull();
  });

  it("Multicast says none to a reader", async () => {
    answers.lookingGlassApi = {
      getMulticastReachability: ok({ domains: [], groups: [] }),
    };
    show(<MulticastReachabilityTab />);
    await screen.findByText(/No sparse\/bidir PIM domains/);
    screen.getByText(/No multicast groups with/);
  });
});

describe("#6800 a record's own page", () => {
  const pages = [
    {
      name: "device",
      api: "networkApi",
      method: "getDevice",
      ui: <DeviceDetailView />,
      missing: "Device not found.",
    },
    {
      name: "VRF",
      api: "vrfsApi",
      method: "get",
      ui: <VRFDetailPage />,
      missing: "VRF not found.",
    },
    {
      name: "ASN",
      api: "asnsApi",
      method: "get",
      ui: <AsnDetailPage />,
      missing: "ASN not found.",
    },
    {
      name: "overlay",
      api: "overlaysApi",
      method: "get",
      ui: <OverlayDetailPage />,
      missing: "Overlay not found.",
    },
    {
      name: "domain",
      api: "domainsApi",
      method: "get",
      ui: <DomainDetailPage />,
      missing: "Domain not found.",
    },
  ];

  describe.each(pages)("$name", ({ name, api, method, ui, missing }) => {
    const open = (answer: Answer) => {
      signInAs(VIEWER);
      answers[api] = { [method]: answer };
      show(ui, "/x/1", "/x/:id");
    };

    it("says a refusal as a refusal", async () => {
      open(refused);
      await screen.findByText(
        new RegExp(`don't have permission to see this ${name}`),
      );
      expect(screen.queryByText(missing)).toBeNull();
    });

    it("says a missing one is not found", async () => {
      open(gone);
      await screen.findByText(missing);
    });

    it("says a failure as a failure", async () => {
      open(broken);
      await screen.findByText(new RegExp(`Couldn't load this ${name}`));
      expect(screen.queryByText(missing)).toBeNull();
    });
  });
});

describe("#6803 support bundle buttons", () => {
  const buttons = () => [
    screen.getByRole("button", { name: /Review scrubbed bundle/ }),
    screen.getByRole("button", { name: /Unscrubbed/ }),
  ];

  it("are off, with the reason, for a Viewer", async () => {
    signInAs(VIEWER);
    show(<SupportBundleSection />);
    await waitFor(() =>
      expect(buttons().map((b) => b.getAttribute("title"))).toEqual([
        "Requires superadmin",
        "Requires superadmin",
      ]),
    );
    for (const b of buttons()) expect(b.hasAttribute("disabled")).toBe(true);
  });

  it("are on for a superadmin", async () => {
    signInAs("superadmin");
    show(<SupportBundleSection />);
    await waitFor(() =>
      expect(buttons().map((b) => b.hasAttribute("disabled"))).toEqual([
        false,
        false,
      ]),
    );
  });
});

describe("#6807 Allocate IP in the tree's right-click menu", () => {
  const space = { id: "sp1", name: "corp", description: "", tags: {} };
  const block = {
    id: "b1",
    space_id: "sp1",
    parent_block_id: null,
    network: "10.0.0.0/16",
    name: "blk",
    utilization_percent: 0,
    tags: {},
    custom_fields: {},
  };
  const subnet = {
    id: "s1",
    space_id: "sp1",
    block_id: "b1",
    network: "10.0.1.0/24",
    name: "lan",
    status: "active",
    total_ips: 254,
    allocated_ips: 0,
    utilization_percent: 0,
    dns_group_ids: [],
    dns_additional_zone_ids: [],
    tags: {},
    custom_fields: {},
  };

  const openMenu = async (grants: G[] | "superadmin") => {
    signInAs(grants);
    answers.ipamApi = {
      listSpaces: ok([space]),
      listBlocks: ok([block]),
      listSubnets: ok([subnet]),
      listAddresses: ok([]),
    };
    answers.addressSetsApi = { list: ok([]) };
    show(<IPAMPage />);
    fireEvent.contextMenu(
      await screen.findByRole("treeitem", { name: "10.0.1.0/24" }),
    );
    return screen.findByRole("menuitem", { name: "Allocate IP" });
  };

  it("opens the dialog for who may allocate, and again when open", async () => {
    const item = await openMenu("superadmin");
    await waitFor(() => expect(item.getAttribute("data-disabled")).toBeNull());
    fireEvent.click(item);
    await screen.findByRole("dialog", { name: "Allocate IP Address" });

    fireEvent.keyDown(document.activeElement ?? document.body, {
      key: "Escape",
    });
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    // The subnet is the open one now.
    fireEvent.contextMenu(
      screen.getByRole("treeitem", { name: "10.0.1.0/24" }),
    );
    fireEvent.click(
      await screen.findByRole("menuitem", { name: "Allocate IP" }),
    );
    await screen.findByRole("dialog", { name: "Allocate IP Address" });
  });

  it("is off, with the button's reason, for a Viewer", async () => {
    const item = await openMenu(VIEWER);
    await waitFor(() =>
      expect(item.getAttribute("title")).toBe(
        "Requires write permission on this subnet or on an address set in it",
      ),
    );
    expect(item.getAttribute("data-disabled")).not.toBeNull();
  });
});

describe("#6809 a button that is off looks off", () => {
  it("has one rule in the base layer", () => {
    const css = readFileSync(resolve(__dirname, "../index.css"), "utf8");
    const base = css.slice(css.indexOf("@apply border-border"));
    expect(base).toMatch(/button:disabled\s*\{[^}]*opacity:\s*0\.5/);
  });

  it("leaves a used slice of the free-space band in full colour", () => {
    answers.ipamApi = { blockFreeSpace: ok([]) };
    show(
      <FreeSpaceBand
        block={{ id: "b1", network: "10.0.0.0/16" } as never}
        childBlocks={[]}
        directSubnets={[
          { id: "s1", network: "10.0.1.0/24", name: "lan" } as never,
        ]}
        onSelectFree={() => {}}
      />,
    );
    return waitFor(() => {
      const used = screen.getByRole("button", { name: /10\.0\.1\.0\/24/ });
      expect(used.hasAttribute("disabled")).toBe(true);
      expect(used.className).toContain("disabled:opacity-100");
    });
  });
});
