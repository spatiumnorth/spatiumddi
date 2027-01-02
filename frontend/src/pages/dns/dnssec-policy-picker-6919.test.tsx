/**
 * @vitest-environment jsdom
 *
 * A signing policy picked and not applied holds back Edit Zone's Save (#6919);
 * one that the zone has stored does not.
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
import type { DNSZone, ZoneDnssecInfo } from "@/lib/api";

const pending = () => new Promise<never>(() => {});
const updateZone = vi.fn((..._args: unknown[]) => Promise.resolve(ZONE));
let dnssecInfo: ZoneDnssecInfo | null = null;

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: { ...actual.authApi, myPermissions: pending },
    dnsApi: {
      ...actual.dnsApi,
      classifyZoneName: pending,
      listGroups: () =>
        Promise.resolve([{ id: "grp-1", server_drivers: ["bind9"] }]),
      getZoneDnssecInfo: () => Promise.resolve(dnssecInfo),
      listDnssecPolicies: () =>
        Promise.resolve([
          { id: "pol-1", name: "strict", algorithm: "ecdsap256sha256" },
        ]),
      updateZone,
      // Edit Zone reads the zone fresh on open (#3269): answer with the row
      // the dialog was opened on.
      listZones: () => Promise.resolve([ZONE]),
    },
    domainsApi: { ...actual.domainsApi, list: pending },
    customersApi: { ...actual.customersApi, list: pending },
    settingsApi: { ...actual.settingsApi, get: pending },
  };
});

vi.mock("@/hooks/useFeatureModules", async () => {
  const actual = await vi.importActual<
    typeof import("@/hooks/useFeatureModules")
  >("@/hooks/useFeatureModules");
  return {
    ...actual,
    useFeatureModules: () => ({ ready: true, enabled: () => true }),
  };
});

const { ZoneModal } = await import("./DNSPage");

const ZONE = {
  id: "zone-1",
  group_id: "grp-1",
  view_id: null,
  name: "signed.example.test.",
  zone_type: "primary",
  kind: "forward",
  ttl: 3600,
  primary_ns: "ns1.signed.example.test.",
  admin_email: "hostmaster.signed.example.test.",
  dnssec_enabled: true,
  color: null,
  forwarders: [],
  forward_only: false,
  masters: [],
  domain_id: null,
  customer_id: null,
} as unknown as DNSZone;

afterEach(() => {
  cleanup();
  updateZone.mockClear();
});

async function open(stored: string | null) {
  dnssecInfo = {
    zone_id: "zone-1",
    zone_name: "signed.example.test.",
    dnssec_enabled: false,
    dnssec_policy_id: stored,
    dnssec_ds_records: [],
    dnssec_synced_at: null,
    keys: [],
    dnssec_multi_signer: false,
    signing_servers: 1,
    signing_unmanaged: false,
  };
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <ZoneModal
        groupId="grp-1"
        views={[]}
        zone={{ ...ZONE, dnssec_enabled: false } as DNSZone}
        onClose={() => {}}
      />
    </QueryClientProvider>,
  );
  await screen.findByRole("option", { name: /strict/ });
  return screen.getByRole<HTMLSelectElement>("combobox", {
    name: "DNSSEC signing policy",
  });
}

const save = () =>
  fireEvent.click(screen.getByRole("button", { name: "Save" }));

describe("the signing policy picker in Edit Zone (#6919)", () => {
  it("lets a zone with a stored policy be saved", async () => {
    const picker = await open("pol-1");
    await waitFor(() => expect(picker.value).toBe("pol-1"));
    fireEvent.change(screen.getByDisplayValue("3600"), {
      target: { value: "1800" },
    });
    save();
    await waitFor(() => expect(updateZone).toHaveBeenCalledTimes(1));
  });

  it("says that a picked policy is not applied", async () => {
    const picker = await open(null);
    fireEvent.change(picker, { target: { value: "pol-1" } });
    save();
    await screen.findByText(/Press Sign zone, or set the picker back/);
    expect(updateZone).not.toHaveBeenCalled();
  });
});
