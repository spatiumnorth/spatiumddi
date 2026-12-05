/**
 * @vitest-environment jsdom
 *
 * A DNS server group may hold a zone of one name once per view. IPAM's zone
 * pickers drew a zone by its name alone, so the two copies were two options
 * nobody could tell apart (#5148). Each test opens the real dialog over two
 * `fa.test.` zones in views `inside` and `outside` of one group, plus an
 * unrelated zone as the positive control, and reads what the picker draws.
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
import type { ReactNode } from "react";
import type { DNSZone, Subnet } from "@/lib/api";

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
                    (answers[name]?.[method as string] ?? pending)(...args),
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { AddAddressModal, EditSubnetModal } = await import("./IPAMPage");
const { BulkAllocateModal } = await import("./BulkAllocateModal");

afterEach(() => {
  cleanup();
  for (const k of Object.keys(answers)) delete answers[k];
});

const zone = (id: string, name: string, view_id: string | null) =>
  ({ id, group_id: "g1", view_id, name, kind: "forward" }) as DNSZone;
const zIn = zone("z-in", "fa.test.", "v-in");
const zOut = zone("z-out", "fa.test.", "v-out");
const zOther = zone("z-other", "other.test.", null);

function answer(api: string, method: string, fn: Answer) {
  (answers[api] ??= {})[method] = fn;
}

const refused = () =>
  Promise.reject(
    Object.assign(new Error("forbidden"), {
      response: { status: 403, data: { detail: "Permission denied" } },
    }),
  );

/** The group and its views, readable (superadmin) or not (no grants). */
function dns(readable: boolean) {
  answer("authApi", "myPermissions", () =>
    Promise.resolve({ is_superadmin: readable, grants: [] }),
  );
  answer("dnsApi", "listZones", () => Promise.resolve([zIn, zOut, zOther]));
  answer("dnsApi", "listGroups", () =>
    readable ? Promise.resolve([{ id: "g1", name: "Lab" }]) : refused(),
  );
  answer("dnsApi", "listViews", () =>
    readable
      ? Promise.resolve([
          { id: "v-in", name: "inside" },
          { id: "v-out", name: "outside" },
        ])
      : refused(),
  );
}

function open(ui: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

function allocate(splitHorizon = false) {
  answer("customFieldsApi", "list", () => Promise.resolve([]));
  answer("ipamApi", "getEffectiveSubnetDns", () =>
    Promise.resolve({ dns_group_ids: ["g1"], dns_zone_id: null }),
  );
  answer("ipamApi", "getSubnet", () =>
    Promise.resolve({ id: "sub-1", dns_split_horizon: splitHorizon }),
  );
  answer("ipamApi", "previewNextIp", () =>
    Promise.resolve({ address: "10.0.0.2", strategy: "sequential" }),
  );
  open(<AddAddressModal subnetId="sub-1" onClose={() => {}} />);
  fireEvent.change(screen.getByPlaceholderText("Required"), {
    target: { value: "web01" },
  });
}

/** The text of each option, by value, once every zone is drawn. */
async function optionText(
  find: () => HTMLSelectElement | null | undefined,
): Promise<Record<string, string>> {
  return waitFor(() => {
    const s = find();
    expect(s).toBeTruthy();
    const out = Object.fromEntries(
      [...s!.options].map((o) => [o.value, o.textContent ?? ""]),
    );
    expect(Object.keys(out)).toEqual(
      expect.arrayContaining(["z-in", "z-out", "z-other"]),
    );
    return out;
  });
}

const allocateSelect = () =>
  (
    screen.getByText("DNS Zone", { selector: "label" })
      .nextElementSibling as HTMLElement
  ).querySelector("select");

describe("IPAM zone pickers tell apart a zone's copies in two views (#5148)", () => {
  it("Allocate IP names the view of each copy", async () => {
    dns(true);
    allocate();
    await screen.findByText("DNS Zone", { selector: "label" });
    await waitFor(async () => {
      const t = await optionText(allocateSelect);
      expect(t["z-other"]).toBe("other.test");
      expect(t["z-in"]).toBe("fa.test (Lab / inside)");
      expect(t["z-out"]).toBe("fa.test (Lab / outside)");
    });
  });

  it("Allocate IP still tells the copies apart when groups and views are refused", async () => {
    dns(false);
    allocate();
    await screen.findByText("DNS Zone", { selector: "label" });
    const t = await optionText(allocateSelect);
    expect(t["z-in"]).not.toBe(t["z-out"]);
    expect(t["z-in"]).toMatch(/^fa\.test \(/);
  });

  it("Allocate IP's extra zones list names the other copy's view", async () => {
    dns(true);
    allocate(true);
    await screen.findByText("Also publish in (extra zones)", {
      selector: "label",
    });
    await screen.findByText("fa.test (Lab / outside)", { selector: "span" });
  });

  it("Edit Subnet's Primary Zone names the view of each copy", async () => {
    dns(true);
    const subnet = {
      id: "sn-1",
      space_id: "sp-1",
      block_id: "b-1",
      network: "10.11.50.0/24",
      dns_inherit_settings: false,
      dns_group_ids: ["g1"],
      dns_zone_id: null,
      dns_additional_zone_ids: [],
    };
    answer("ipamApi", "getSubnet", () => Promise.resolve(subnet));
    answer("ipamApi", "getEffectiveBlockDns", () =>
      Promise.resolve({ dns_group_ids: [] }),
    );
    open(
      <EditSubnetModal
        subnet={subnet as unknown as Subnet}
        onClose={() => {}}
      />,
    );
    fireEvent.click(await screen.findByRole("button", { name: "DNS" }));
    await waitFor(async () => {
      const t = await optionText(
        () => screen.queryByLabelText("Primary Zone") as HTMLSelectElement,
      );
      expect(t["z-in"]).toBe("fa.test. (Lab / inside)");
      expect(t["z-out"]).toBe("fa.test. (Lab / outside)");
    });
  });

  it("Bulk allocate's Forward zone names the view of each copy", async () => {
    dns(true);
    answer("ipamApi", "getEffectiveSubnetDns", () =>
      Promise.resolve({ dns_group_ids: ["g1"], dns_zone_id: null }),
    );
    open(
      <BulkAllocateModal
        subnet={{ id: "s", network: "10.11.50.0/24", name: "x" } as Subnet}
        onClose={() => {}}
      />,
    );
    await waitFor(async () => {
      const t = await optionText(
        () =>
          screen.queryByText("Forward zone", { selector: "label" })
            ?.nextElementSibling as HTMLSelectElement,
      );
      expect(t["z-in"]).toBe("fa.test. (Lab / inside)");
      expect(t["z-out"]).toBe("fa.test. (Lab / outside)");
    });
  });
});
