/**
 * @vitest-environment jsdom
 *
 * Unsign on the DNSSEC card asks first (#7391): the question names the DS
 * record at the parent, shows the zone's DS set and wants a tick. The DS set
 * stays readable on the unsigned zone.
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
let dnssecInfo: ZoneDnssecInfo | null = null;
const unsign = vi.fn(() => Promise.resolve(null));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
    },
    dnsApi: {
      ...actual.dnsApi,
      classifyZoneName: pending,
      listGroups: () =>
        Promise.resolve([{ id: "grp-1", server_drivers: ["bind9"] }]),
      unsignZoneDnssec: unsign,
      getZoneDnssecInfo: () => Promise.resolve(dnssecInfo),
      listDnssecPolicies: () => Promise.resolve([]),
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
const { dnsApi } = await import("@/lib/api");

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

const DS =
  "1002 13 2 abababababababababababababababababababababababababababababababab";
const INFO: ZoneDnssecInfo = {
  zone_id: "zone-1",
  zone_name: "signed.example.test.",
  dnssec_enabled: true,
  dnssec_policy_id: null,
  dnssec_ds_records: [DS],
  dnssec_synced_at: "2026-11-19T05:51:40Z",
  keys: [],
  dnssec_multi_signer: false,
  signing_servers: 1,
  signing_unmanaged: false,
};

afterEach(() => {
  cleanup();
  dnssecInfo = null;
  unsign.mockClear();
});

function open(info: ZoneDnssecInfo) {
  dnssecInfo = info;
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <ZoneModal groupId="grp-1" views={[]} zone={ZONE} onClose={() => {}} />
    </QueryClientProvider>,
  );
}

describe("Unsign on the DNSSEC card (#7391)", () => {
  it("asks first, names the DS record and waits for the tick", async () => {
    open(INFO);
    await screen.findByText(DS);
    const button = screen.getByRole("button", {
      name: "Unsign",
    }) as HTMLButtonElement;
    await waitFor(() => expect(button.disabled).toBe(false));
    fireEvent.click(button);

    expect(unsign).not.toHaveBeenCalled();
    expect(document.body.textContent).toMatch(
      /remove the DS record at the parent \(registrar\) and wait for its TTL/,
    );
    // Once on the card, once in the question.
    expect(screen.getAllByText(DS)).toHaveLength(2);

    const confirm = screen.getAllByRole("button", {
      name: "Unsign",
    })[1] as HTMLButtonElement;
    expect(confirm.disabled).toBe(true);
    fireEvent.click(screen.getByLabelText(/parent zone holds no DS record/));
    fireEvent.click(confirm);
    await waitFor(() => expect(unsign).toHaveBeenCalledWith("grp-1", "zone-1"));
  });

  it("keeps the DS set readable on the unsigned zone", async () => {
    open({
      ...INFO,
      dnssec_enabled: false,
      dnssec_ds_records: [],
      unsigned_ds_records: [DS],
    });

    await screen.findByText(DS);
    expect(document.body.textContent).toMatch(
      /DS records the zone had when it was unsigned/,
    );
  });

  it("names an earlier signing's record, and lets it be said gone (#7605)", async () => {
    const older = "2002 13 2 " + "cd".repeat(32);
    const removed = vi
      .spyOn(dnsApi, "ackZoneDnssecDsRemoved")
      .mockResolvedValue(INFO);
    open({
      ...INFO,
      dnssec_enabled: false,
      dnssec_ds_records: [],
      unsigned_ds_records: [DS, older],
      earlier_ds_records: [older],
    });

    await screen.findByText(DS);
    expect(screen.getAllByText("from an earlier signing")).toHaveLength(1);
    fireEvent.click(
      screen.getByRole("button", {
        name: "All of these are gone from the parent",
      }),
    );
    await waitFor(() =>
      expect(removed).toHaveBeenCalledWith("grp-1", "zone-1", [DS, older]),
    );
  });

  it("keeps an unused key's record on the signed zone (#7605)", async () => {
    const older = "2002 13 2 " + "cd".repeat(32);
    open({
      ...INFO,
      unsigned_ds_records: [older],
      earlier_ds_records: [older],
    });

    await screen.findByText(older);
    expect(document.body.textContent).toMatch(
      /DS records handed out before, for keys that are being replaced or are gone/,
    );
  });
});
