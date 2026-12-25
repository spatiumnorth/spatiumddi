/**
 * @vitest-environment jsdom
 *
 * After "Move zone" the page shows the zone under its new server group and
 * sends everything there (#6437). The address changed but the page kept the
 * old selection, so Add Record answered "Zone not found" until a reload.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

type Answer = (...args: unknown[]) => unknown;
const answers: Record<string, Answer> = {};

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
                    ((name === "dnsApi" && answers[method]) || pending)(
                      ...args,
                    ),
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return {
    ...actual,
    usePermissions: () => ({
      can: () => true,
      isSuperadmin: true,
      isLoading: false,
    }),
  };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { DNSPage } = await import("@/pages/dns/DNSPage");

const group = (id: string, name: string) => ({
  id,
  name,
  description: "",
  group_type: "internal",
  default_view: null,
  is_recursive: false,
  catalog_zones_enabled: false,
  catalog_zone_name: "",
  server_drivers: [],
});

const ZONE = {
  id: "zone-1",
  group_id: "grp-1",
  view_id: null,
  name: "example.com.",
  zone_type: "primary",
  kind: "forward",
  ttl: 3600,
  refresh: 86400,
  retry: 7200,
  expire: 3600000,
  minimum: 3600,
  primary_ns: "ns1.example.com.",
  admin_email: "hostmaster.example.com.",
  is_auto_generated: false,
  linked_subnet_id: null,
  dnssec_enabled: false,
  forwarders: [],
  forward_only: false,
  masters: [],
  tailscale_tenant_id: null,
  customer_id: null,
  last_serial: 1,
};

afterEach(() => {
  cleanup();
  for (const k of Object.keys(answers)) delete answers[k];
  localStorage.clear();
  sessionStorage.clear();
});

/** Two groups; the zone lives in one and a move takes it to the other. */
function api() {
  const calls: { method: string; groupId: unknown }[] = [];
  let home = "grp-1";
  const seen =
    (method: string, answer: Answer) =>
    (...args: unknown[]) => {
      calls.push({ method, groupId: args[0] });
      return answer(...args);
    };
  Object.assign(answers, {
    listGroups: async () => [group("grp-1", "alpha"), group("grp-2", "beta")],
    listZones: seen("listZones", async (g) =>
      g === home ? [{ ...ZONE, group_id: home }] : [],
    ),
    listViews: async () => [],
    listServers: async () => [],
    listRecords: async () => ({ items: [], total: 0, page: 1, page_size: 50 }),
    createRecord: seen("createRecord", async () => ({})),
    getZoneServerState: seen("getZoneServerState", async () => ({
      servers: [],
    })),
    previewZoneMove: async () => ({
      zone_name: ZONE.name,
      target_group_name: "beta",
      name_collision: false,
      dnssec_unsupported_drivers: [],
      acl_names_lost: [],
      key_names_lost: [],
      required_acknowledgements: [],
      warnings: [],
      acl_keys_lost: [],
      source_drivers: [],
      target_drivers: [],
      records_widened_by_view: {},
    }),
    commitZoneMove: async () => {
      home = "grp-2";
      return {};
    },
  });
  return calls;
}

function show(url: string) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[url]}>
        <DNSPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

async function moveTheZone() {
  fireEvent.click(await screen.findByRole("button", { name: /^Zone/ }));
  fireEvent.click(await screen.findByRole("menuitem", { name: /^Move/ }));
  const dialog = await screen.findByRole("dialog");
  await within(dialog).findByRole("option", { name: "beta" });
  fireEvent.change(within(dialog).getByRole("combobox"), {
    target: { value: "grp-2" },
  });
  fireEvent.change(await within(dialog).findByRole("textbox"), {
    target: { value: ZONE.name },
  });
  const go = within(dialog).getByRole("button", { name: "Move zone" });
  await waitFor(() => expect((go as HTMLButtonElement).disabled).toBe(false));
  fireEvent.click(go);
}

/** The page asks the new group about the zone, and Add Record goes there. */
async function expectThePageInTheNewGroup(
  calls: ReturnType<typeof api>,
  from: number,
) {
  await waitFor(() =>
    expect(
      calls.slice(from).filter((c) => c.method === "getZoneServerState"),
    ).toContainEqual({ method: "getZoneServerState", groupId: "grp-2" }),
  );
  fireEvent.click(screen.getByRole("button", { name: /Add Record/ }));
  const dialog = await screen.findByRole("dialog");
  fireEvent.change(within(dialog).getByPlaceholderText(/@ for apex/), {
    target: { value: "www" },
  });
  fireEvent.change(within(dialog).getByLabelText("Value"), {
    target: { value: "192.0.2.10" },
  });
  fireEvent.submit(dialog.querySelector("form")!);
  await waitFor(() =>
    expect(calls.filter((c) => c.method === "createRecord")).toEqual([
      { method: "createRecord", groupId: "grp-2" },
    ]),
  );
}

describe("Move zone leaves the page on the zone in its new group (#6437)", () => {
  it("when the zone was opened by its address", async () => {
    const calls = api();
    show("/dns?group=grp-1&zone=zone-1");
    await screen.findByRole("button", { name: /^Zone/ });
    const from = calls.length;
    await moveTheZone();
    await expectThePageInTheNewGroup(calls, from);
  });

  it("when the zone was opened from the tree", async () => {
    const calls = api();
    show("/dns");
    fireEvent.click(await screen.findByRole("button", { name: "alpha" }));
    fireEvent.click(await screen.findByRole("button", { name: "Expand com" }));
    fireEvent.click(await screen.findByRole("button", { name: "example.com" }));
    await screen.findByRole("button", { name: /^Zone/ });
    const from = calls.length;
    await moveTheZone();
    await expectThePageInTheNewGroup(calls, from);
  });
});
