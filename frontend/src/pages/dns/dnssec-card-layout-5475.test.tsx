/**
 * @vitest-environment jsdom
 *
 * The DNSSEC card keeps its action button inside the Edit Zone dialog (#5475).
 *
 * The action group was `shrink-0` inside a non-wrapping row, so a wide policy
 * select plus the description pushed "Sign zone" past the dialog edge and the
 * label squeezed to a character or two.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { DNSZone, ZoneDnssecInfo } from "@/lib/api";

const pending = () => new Promise<never>(() => {});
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
      listDnssecPolicies: () => Promise.resolve([]),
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

afterEach(() => cleanup());

describe("the DNSSEC card layout (#5475)", () => {
  it("lets the row wrap and keeps the Sign zone label on one line", async () => {
    dnssecInfo = {
      zone_id: "zone-1",
      zone_name: "signed.example.test.",
      dnssec_enabled: false,
      dnssec_policy_id: null,
      dnssec_ds_records: [],
      dnssec_synced_at: null,
      keys: [],
      dnssec_multi_signer: false,
      signing_servers: 1,
      signing_unmanaged: false,
    };
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <ZoneModal
          groupId="grp-1"
          views={[]}
          zone={{ ...ZONE, dnssec_enabled: false } as DNSZone}
          onClose={() => {}}
        />
      </QueryClientProvider>,
    );
    const btn = await screen.findByRole("button", { name: "Sign zone" });
    const actions = screen.getByTestId("dnssec-card-actions");
    expect(actions.contains(btn)).toBe(true);
    expect(actions.className).toContain("flex-wrap");
    expect(actions.className).not.toMatch(/(^|\s)shrink-0(\s|$)/);
    expect(actions.className).toContain("whitespace-nowrap");
    expect(screen.getByTestId("dnssec-card-header").className).toContain(
      "flex-wrap",
    );
  });
});
