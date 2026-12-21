/**
 * @vitest-environment jsdom
 *
 * Richer hover descriptions (#4211). An icon-only control whose one-word
 * label left the user guessing now carries a sentence on what it does and
 * what it affects, shown by the styled tooltip layer (#4210). The short
 * label stays the accessible name, and a denied control still shows its
 * permission reason in place of the description.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { ReactNode } from "react";
import { TooltipLayer } from "@/components/ui/tooltip";

type Answer = (...args: unknown[]) => unknown;
const answers: Record<string, Record<string, Answer>> = {};
const perm = { allowed: true };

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

vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return {
    ...actual,
    usePermissions: () => ({
      can: () => perm.allowed,
      isSuperadmin: perm.allowed,
      isLoading: false,
    }),
  };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { ServerScopesTab } = await import("@/pages/dhcp/DHCPPage");
const { MacBlocksTab } = await import("@/pages/dhcp/MacBlocksTab");
const { DevicePoliciesTab } = await import("@/pages/dhcp/DevicePoliciesTab");
const { IPAMTemplatesPage } = await import("@/pages/admin/IPAMTemplatesPage");

afterEach(() => {
  cleanup();
  perm.allowed = true;
  for (const k of Object.keys(answers)) delete answers[k];
});

const STAMP = "2026-10-03T00:00:00Z";

function show(ui: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <TooltipLayer />
        {ui}
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

/** Hover the control and wait for the layer's 300 ms delay. */
async function tipOf(btn: HTMLElement): Promise<string> {
  fireEvent.pointerOver(btn, { pointerType: "mouse" });
  const tip = await screen.findByRole("tooltip");
  return tip.textContent ?? "";
}

describe("richer tooltips on icon-only controls", () => {
  it("DHCP scope Delete says what goes with it and where it can be restored", async () => {
    answers.dhcpApi = {
      listScopesByGroup: async () => [
        {
          id: "sc1",
          subnet_id: "sn1",
          group_id: "g1",
          name: "office-lan",
          description: "",
          enabled: true,
          lease_time: 3600,
          address_family: "ipv4",
          pools: [],
          static_assignments: [],
          options: {},
        },
      ],
      listGroups: async () => [],
    };
    answers.ipamApi = { listSubnets: async () => [] };
    show(<ServerScopesTab groupId="g1" />);
    const del = await screen.findByRole("button", {
      name: "Delete scope office-lan",
    });
    const text = await tipOf(del);
    expect(text).toMatch(/pools and reservations/);
    expect(text).toMatch(/Trash/);
    expect(text.length).toBeLessThanOrEqual(240);
  });

  it("MAC block Delete says the device can lease again", async () => {
    answers.dhcpApi = {
      listMacBlocks: async () => [
        {
          id: "b1",
          group_id: "g1",
          mac_address: "aa:bb:cc:dd:ee:ff",
          reason: "rogue",
          description: "",
          enabled: true,
          expires_at: null,
          created_at: STAMP,
          modified_at: STAMP,
          vendor: null,
          ipam_matches: [],
        },
      ],
    };
    show(<MacBlocksTab groupId="g1" />);
    const del = await screen.findByRole("button", { name: "Delete" });
    expect(await tipOf(del)).toMatch(/request DHCP leases again/);
  });

  it("keyboard focus shows the device-policy preview description; the name stays short", async () => {
    answers.dhcpApi = {
      listDevicePolicies: async () => [
        {
          id: "p1",
          group_id: "g1",
          name: "cameras",
          description: "",
          enabled: true,
          class_name: "cams",
          device_classes: [],
          options: {},
          lease_time: null,
          match_override: null,
          include_ambiguous: false,
          priority: 1,
          created_at: STAMP,
          modified_at: STAMP,
        },
      ],
    };
    show(<DevicePoliciesTab groupId="g1" />);
    const btn = await screen.findByRole("button", {
      name: "Preview compiled match",
    });
    act(() => btn.focus());
    const tip = screen.getByRole("tooltip");
    expect(tip.textContent).toMatch(/Kea match expression/);
    expect(tip.textContent).toMatch(/Changes nothing/);
  });

  it("IPAM template Reapply describes the overwrite, and still gives the disabled reason", async () => {
    const tpl = {
      id: "p1",
      name: "branch-site",
      description: "",
      applies_to: "subnet",
      tags: {},
      custom_fields: {},
      dns_group_id: null,
      dns_zone_id: null,
      dns_additional_zone_ids: null,
      dhcp_group_id: null,
      ddns_enabled: false,
      ddns_hostname_policy: "client_or_generated",
      ddns_domain_override: null,
      ddns_ttl: null,
      child_layout: null,
      applied_count: 3,
      created_at: STAMP,
      modified_at: STAMP,
    };
    answers.ipamApi = { listTemplates: async () => [tpl] };
    const { unmount } = show(<IPAMTemplatesPage />);
    const btn = await screen.findByRole("button", {
      name: "Reapply across all instances",
    });
    expect(await tipOf(btn)).toMatch(/overwriting local overrides/);
    unmount();
    cleanup();

    answers.ipamApi = {
      listTemplates: async () => [{ ...tpl, applied_count: 0 }],
    };
    show(<IPAMTemplatesPage />);
    const off = await screen.findByRole("button", {
      name: "Reapply across all instances",
    });
    expect(await tipOf(off)).toMatch(/Not applied anywhere yet/);
  });
});
