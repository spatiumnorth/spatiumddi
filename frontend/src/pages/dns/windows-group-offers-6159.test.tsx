/**
 * @vitest-environment jsdom
 *
 * A Windows DNS group is offered only what it can do (#6159): no DNSSEC, no
 * secondary / stub / forward zone, and no rndc / REST port or key on a server.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const pending = () => new Promise<never>(() => {});
let groups: Array<Record<string, unknown>> = [];
let stored: Record<string, unknown> = {};

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    settingsApi: {
      ...actual.settingsApi,
      get: () => Promise.resolve(stored),
    },
    dnsApi: {
      ...actual.dnsApi,
      classifyZoneName: pending,
      listGroups: () => Promise.resolve(groups),
      listZones: () =>
        Promise.resolve([
          { id: "z", name: "a.example.com.", zone_type: "primary" },
        ]),
      listServers: () =>
        Promise.resolve([{ id: "s", driver: "windows_dns", roles: [] }]),
      getZoneDnssecInfo: () => Promise.resolve({ dnssec_enabled: false }),
      listDnssecPolicies: () => Promise.resolve([]),
    },
    domainsApi: { ...actual.domainsApi, list: pending },
    customersApi: { ...actual.customersApi, list: pending },
  };
});
const { ZoneModal, ServerModal } = await import("./DNSPage");

const WINDOWS = {
  id: "g1",
  name: "w",
  server_drivers: ["windows_dns"],
  dnssec_signing_supported: false,
  unsupported_zone_types: ["secondary", "stub", "forward"],
};

function wrap(ui: React.ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

function typeOptions() {
  const select = screen.getByText("Type", { selector: "label" })
    .nextElementSibling as HTMLSelectElement;
  return Array.from(select.options).map((o) => o.value);
}

afterEach(() => {
  cleanup();
  groups = [];
  stored = {};
});

describe("Add Zone on a Windows group (#6159)", () => {
  it("offers Primary only and no DNSSEC, whatever Settings holds", async () => {
    groups = [WINDOWS];
    stored = { dns_default_zone_type: "forward" };
    wrap(<ZoneModal groupId="g1" views={[]} onClose={() => {}} />);
    await waitFor(() => expect(typeOptions()).toEqual(["primary"]));
    expect(screen.queryByText("Enable DNSSEC after creation")).toBeNull();
    expect(
      screen.getByText(
        "Not available: a server in this group cannot sign zones.",
      ),
    ).toBeTruthy();
  });

  it("offers everything on a group that can do it", async () => {
    groups = [{ id: "g1", name: "b", server_drivers: ["bind9"] }];
    wrap(<ZoneModal groupId="g1" views={[]} onClose={() => {}} />);
    await waitFor(() =>
      expect(screen.getByText("Enable DNSSEC after creation")).toBeTruthy(),
    );
    expect(typeOptions()).toEqual(["primary", "secondary", "stub", "forward"]);
  });

  it("shows no Sign zone button on an existing zone", async () => {
    groups = [WINDOWS];
    const zone = { id: "z", name: "a.example.com.", zone_type: "primary" };
    wrap(
      <ZoneModal
        groupId="g1"
        views={[]}
        zone={zone as never}
        onClose={() => {}}
      />,
    );
    await waitFor(() =>
      expect(screen.getByText(/Signing is not available here/)).toBeTruthy(),
    );
    expect(screen.queryByRole("button", { name: "Sign zone" })).toBeNull();
  });
});

describe("Add Server for Windows DNS (#6159)", () => {
  it("shows no rndc / REST port or key, and says records use WinRM", async () => {
    wrap(
      <ServerModal
        groupId="g1"
        server={{ id: "s", driver: "windows_dns", roles: [] } as never}
        onClose={() => {}}
      />,
    );
    expect(await screen.findByText(/Windows DNS:/)).toBeTruthy();
    expect(screen.queryByText("API Port (rndc / REST)")).toBeNull();
    expect(screen.queryByText(/API Key/)).toBeNull();
    expect(document.body.textContent).toContain(
      "records are written with PowerShell over WinRM",
    );
  });
});
