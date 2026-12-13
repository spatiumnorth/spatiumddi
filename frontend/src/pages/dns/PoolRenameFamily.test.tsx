/**
 * @vitest-environment jsdom
 *
 * Edit pool's Record name and member family (#5332, #5333). A record-name
 * change is sent and a refusal is shown; the record type is fixed once the
 * pool exists; a member of the wrong family is flagged in the dialog and on
 * the pool card as not served.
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
import type { DNSPool, DNSServerGroup, DNSZone } from "@/lib/api";

const STAMP = "2026-12-01T00:00:00Z";
const MEMBER = {
  pool_id: "pool-1",
  weight: 1,
  enabled: true,
  serving_cidrs: [],
  site_id: null,
  last_check_at: null,
  consecutive_failures: 0,
  consecutive_successes: 0,
  created_at: STAMP,
  modified_at: STAMP,
};
const STORED = {
  id: "pool-1",
  group_id: "g1",
  zone_id: "z1",
  name: "web",
  description: "",
  record_name: "www",
  record_type: "A",
  ttl: 30,
  enabled: true,
  hc_type: "none",
  hc_target_port: null,
  hc_path: "/",
  hc_method: "GET",
  hc_verify_tls: false,
  hc_expected_status_codes: [200],
  hc_interval_seconds: 30,
  hc_timeout_seconds: 5,
  hc_unhealthy_threshold: 2,
  hc_healthy_threshold: 2,
  next_check_at: null,
  last_checked_at: null,
  created_at: STAMP,
  modified_at: STAMP,
  members: [
    {
      ...MEMBER,
      id: "m1",
      address: "192.0.2.1",
      last_check_state: "healthy",
      last_check_error: null,
      family_mismatch: false,
    },
    {
      ...MEMBER,
      id: "m2",
      address: "2001:db8::5",
      last_check_state: "unhealthy",
      last_check_error: "Member address 2001:db8::5 is IPv6: not served",
      family_mismatch: true,
    },
  ],
} as unknown as DNSPool;

const editPool = vi.fn();
const createPool = vi.fn();
const myPermissions = vi.fn(() =>
  Promise.resolve({ is_superadmin: true, grants: [] }),
);

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: { ...actual.authApi, myPermissions: () => myPermissions() },
    dnsApi: {
      ...actual.dnsApi,
      editPool: (id: string, data: unknown) => editPool(id, data),
      createPool: (g: string, z: string, data: unknown) =>
        createPool(g, z, data),
      getPool: () => Promise.resolve(STORED),
      listPools: () => Promise.resolve([STORED]),
    },
    sitesApi: {
      ...actual.sitesApi,
      list: () => new Promise<never>(() => {}),
    },
  };
});

const { PoolModal, PoolsView } = await import("./PoolsView");
const { memberFamilyHint } = await import("@/lib/pool-family");

function wrap(ui: React.ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

const field = (label: string) =>
  screen.getByText(label, { selector: "label" }).nextElementSibling as
    | HTMLInputElement
    | HTMLSelectElement;

async function openEdit() {
  wrap(
    <PoolModal
      group={{ id: "g1" } as DNSServerGroup}
      zone={{ id: "z1", name: "example.test." } as DNSZone}
      pool={STORED}
      onClose={() => {}}
    />,
  );
  await waitFor(() => screen.getByText("Record name", { selector: "label" }));
}

afterEach(() => {
  cleanup();
  editPool.mockReset();
  createPool.mockReset();
});

describe("edit pool record name and member family (#5332, #5333)", () => {
  it("sends a record-name change and shows the API's refusal", async () => {
    editPool.mockRejectedValue({
      isAxiosError: true,
      response: {
        status: 409,
        data: {
          detail: "A pool already owns the record name 'api' in this zone",
        },
      },
    });
    await openEdit();
    fireEvent.change(field("Record name"), { target: { value: "api" } });
    fireEvent.submit(field("Name").form!);
    await waitFor(() => expect(editPool).toHaveBeenCalledTimes(1));
    expect(editPool.mock.calls[0][1]).toMatchObject({
      pool: { record_name: "api" },
    });
    expect(
      await screen.findByText(/already owns the record name 'api'/),
    ).toBeTruthy();
  });

  it("shows a create 422 that names the family", async () => {
    createPool.mockRejectedValue({
      isAxiosError: true,
      response: {
        status: 422,
        data: {
          detail: [
            {
              loc: ["body"],
              msg: "Value error, Member address 2001:db8::1 is IPv6, but this pool's record type is A, which takes IPv4 addresses",
              type: "value_error",
            },
          ],
        },
      },
    });
    wrap(
      <PoolModal
        group={{ id: "g1" } as DNSServerGroup}
        zone={{ id: "z1", name: "example.test." } as DNSZone}
        onClose={() => {}}
      />,
    );
    fireEvent.change(field("Name"), { target: { value: "v" } });
    fireEvent.change(field("Record name"), { target: { value: "v" } });
    // A TCP check needs a port (#4307); this test is about the refusal.
    fireEvent.change(field("Type"), { target: { value: "none" } });
    fireEvent.click(screen.getByText("Add member"));
    fireEvent.change(screen.getByPlaceholderText("10.0.0.10"), {
      target: { value: "2001:db8::1" },
    });
    fireEvent.submit(field("Name").form!);
    await waitFor(() => expect(createPool).toHaveBeenCalledTimes(1));
    expect(
      await screen.findByText(/Member address 2001:db8::1 is IPv6/),
    ).toBeTruthy();
    expect(screen.getByRole("dialog")).toBeTruthy();
  });

  it("fixes the record type once the pool exists", async () => {
    await openEdit();
    expect((field("Record type") as HTMLSelectElement).disabled).toBe(true);
  });

  it("flags a wrong-family member address in the dialog", async () => {
    await openEdit();
    expect(
      screen.getByText("An A pool takes IPv4 addresses; this one is IPv6."),
    ).toBeTruthy();
    expect(memberFamilyHint("192.0.2.1", "A")).toBeNull();
    expect(memberFamilyHint("192.0.2.1", "AAAA")).toMatch(/IPv4/);
    expect(memberFamilyHint("2001:db8::1", "AAAA")).toBeNull();
  });

  it("marks a family_mismatch member not served on the pool card", async () => {
    wrap(
      <PoolsView
        group={{ id: "g1", server_drivers: ["bind9"] } as DNSServerGroup}
        zone={{ id: "z1", name: "example.test." } as DNSZone}
      />,
    );
    const badge = await screen.findByText("wrong family · not served");
    expect(badge.getAttribute("title")).toMatch(/2001:db8::5 is IPv6/);
    // the healthy-looking count leaves it out
    expect(screen.getByText("1/2 live")).toBeTruthy();
  });
});
