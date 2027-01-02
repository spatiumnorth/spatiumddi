/**
 * @vitest-environment jsdom
 *
 * Edit Zone offers BIND's per-zone check-names and max-records-per-type
 * (#3582) on a BIND9 group, saves only what changed, and does not offer them
 * on a group with another driver (the API refuses them there).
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
import type { ReactNode } from "react";

type Answer = (...args: unknown[]) => unknown;
/** Per API object, the calls a test answers. Anything else stays pending,
 *  so no test here ever reaches the network. */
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

// A superadmin: Edit Group is superadmin-only.
vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return {
    ...actual,
    usePermissions: () => ({
      can: () => true,
      hasAnyGrantFor: () => true,
      isSuperadmin: true,
      isLoading: false,
    }),
  };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { DNSPage } = await import("@/pages/dns/DNSPage");

const STAMP = "2026-10-15T00:00:00Z";

const GROUP = {
  id: "grp-1",
  name: "corp",
  description: "",
  group_type: "internal",
  default_view: null,
  is_recursive: false,
  catalog_zones_enabled: false,
  catalog_zone_name: "",
  server_drivers: ["bind9"],
  created_at: STAMP,
  modified_at: STAMP,
};

function zone(id: string, name: string) {
  return {
    id,
    group_id: "grp-1",
    view_id: null,
    name,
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
    dnssec_ds_records: null,
    dnssec_synced_at: null,
    color: null,
    last_serial: 1,
    last_pushed_at: null,
    allow_query: null,
    allow_transfer: null,
    also_notify: null,
    notify_enabled: null,
    forwarders: [],
    forward_only: false,
    masters: [],
    tailscale_tenant_id: null,
    customer_id: null,
    created_at: STAMP,
    modified_at: STAMP,
  };
}

const ZONES = [zone("zone-1", "example.com."), zone("zone-2", "example.net.")];

function show(ui: ReactNode, url: string) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[url]}>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

function topDialog(): HTMLElement {
  const dialogs = screen.getAllByRole("dialog");
  return dialogs[dialogs.length - 1];
}

afterEach(() => {
  cleanup();
  for (const k of Object.keys(answers)) delete answers[k];
  localStorage.clear();
  sessionStorage.clear();
});

async function openEditZone() {
  fireEvent.click(await screen.findByRole("button", { name: /^Zone/ }));
  fireEvent.click(await screen.findByRole("menuitem", { name: /Edit Zone/ }));
  await waitFor(() => topDialog());
}

function api(group = GROUP, zoneRow: Record<string, unknown> = ZONES[0]) {
  const saved: Record<string, unknown>[] = [];
  answers.dnsApi = {
    listGroups: async () => [group],
    listZones: async () => [zoneRow, ZONES[1]],
    listViews: async () => [],
    listServers: async () => [],
    updateZone: async (_g: unknown, _z: unknown, d: unknown) => {
      saved.push(d as Record<string, unknown>);
      return { ...zoneRow, ...(d as object) };
    },
  };
  return saved;
}

describe("Edit Zone: check-names and max-records-per-type (#3582)", () => {
  it("sends the chosen values, and only them", async () => {
    const saved = api();
    show(<DNSPage />, "/dns?group=grp-1&zone=zone-1");
    await openEditZone();
    const dialog = topDialog();
    const select = (
      await within(dialog).findByText("Check names", {
        selector: "label",
      })
    ).nextElementSibling as HTMLSelectElement;
    const limit = (
      await within(dialog).findByText("Max records per type", {
        selector: "label",
      })
    ).nextElementSibling as HTMLInputElement;
    expect(select.value).toBe("");
    expect(limit.value).toBe("");
    fireEvent.change(select, { target: { value: "ignore" } });
    fireEvent.change(limit, { target: { value: "250" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(saved).toHaveLength(1));
    expect(saved[0]).toEqual({
      check_names: "ignore",
      max_records_per_type: 250,
    });
  });

  it("shows stored values and clears them with null", async () => {
    const saved = api(GROUP, {
      ...ZONES[0],
      check_names: "warn",
      max_records_per_type: 0,
    });
    show(<DNSPage />, "/dns?group=grp-1&zone=zone-1");
    await openEditZone();
    const dialog = topDialog();
    const select = (
      await within(dialog).findByText("Check names", {
        selector: "label",
      })
    ).nextElementSibling as HTMLSelectElement;
    const limit = (
      await within(dialog).findByText("Max records per type", {
        selector: "label",
      })
    ).nextElementSibling as HTMLInputElement;
    expect(select.value).toBe("warn");
    expect(limit.value).toBe("0");
    fireEvent.change(select, { target: { value: "" } });
    fireEvent.change(limit, { target: { value: "" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    await waitFor(() => expect(saved).toHaveLength(1));
    expect(saved[0]).toEqual({ check_names: null, max_records_per_type: null });
  });

  it("refuses a limit that is not a whole number", async () => {
    const saved = api();
    show(<DNSPage />, "/dns?group=grp-1&zone=zone-1");
    await openEditZone();
    const dialog = topDialog();
    const limit = (
      await within(dialog).findByText("Max records per type", {
        selector: "label",
      })
    ).nextElementSibling as HTMLInputElement;
    fireEvent.change(limit, { target: { value: "ten" } });
    fireEvent.click(within(dialog).getByRole("button", { name: "Save" }));
    expect(
      (await within(dialog).findAllByText(/whole number/)).length,
    ).toBeGreaterThan(0);
    expect(saved).toHaveLength(0);
  });

  it("is not offered on a group with a non-BIND9 server", async () => {
    api({ ...GROUP, server_drivers: ["bind9", "powerdns"] });
    show(<DNSPage />, "/dns?group=grp-1&zone=zone-1");
    await openEditZone();
    await within(topDialog()).findByText("Default TTL (seconds)", {
      selector: "label",
    });
    expect(within(topDialog()).queryByText("Check names")).toBeNull();
    expect(within(topDialog()).queryByText("Max records per type")).toBeNull();
  });
});
