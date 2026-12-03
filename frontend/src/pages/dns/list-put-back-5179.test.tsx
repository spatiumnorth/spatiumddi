/**
 * @vitest-environment jsdom
 *
 * Edit view, Edit Zone and Edit DNS Server send a changed list whole, and the
 * API stores it as sent. When another client changed the same list after the
 * dialog opened, the Save used to put that change back (#5179). The Save now
 * re-reads the row, and a list that moved since open is refused with a message
 * and nothing sent; a Save that changes only another field still goes through.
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
import type { DNSServer, DNSView, DNSZone } from "@/lib/api";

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

const { ServerModal, ZoneModal, ViewModal } =
  await import("@/pages/dns/DNSPage");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
});

function open(ui: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

const save = () =>
  fireEvent.click(screen.getByRole("button", { name: /^Save/ }));

/** First read answers `opened`; every later read answers `later`. */
function reads<T>(opened: T, later: T) {
  let n = 0;
  return () => Promise.resolve([n++ === 0 ? opened : later]);
}

describe("Edit view (#5179)", () => {
  const opened = {
    id: "v-1",
    group_id: "g-1",
    name: "guest",
    description: "d",
    match_clients: ["10.133.0.0/16", "10.134.0.0/16"],
    match_destinations: [],
    recursion: true,
    order: 0,
  } as unknown as DNSView;
  const later = {
    ...opened,
    match_clients: [...opened.match_clients, "10.135.0.0/16"],
  } as DNSView;

  it("refuses a match-clients Save when another client changed the list", async () => {
    const updateView = vi.fn(() => Promise.resolve(later));
    answers.dnsApi = { listViews: reads(opened, later), updateView };
    open(<ViewModal groupId="g-1" view={opened} onClose={() => {}} />);
    const first = await screen.findByDisplayValue(/10\.133\.0\.0\/16/);
    fireEvent.change(first, {
      target: { value: "10.136.0.0/16\n10.134.0.0/16" },
    });
    save();
    expect(await screen.findByText(/Match clients changed since/)).toBeTruthy();
    expect(updateView).not.toHaveBeenCalled();
  });

  it("still saves a Description-only change", async () => {
    const updateView = vi.fn(() => Promise.resolve(later));
    answers.dnsApi = { listViews: reads(opened, later), updateView };
    open(<ViewModal groupId="g-1" view={opened} onClose={() => {}} />);
    const d = await screen.findByDisplayValue("d");
    fireEvent.change(d, { target: { value: "new" } });
    save();
    await waitFor(() => expect(updateView).toHaveBeenCalled());
    expect(updateView).toHaveBeenCalledWith("g-1", "v-1", {
      description: "new",
    });
  });

  it("saves a match-clients change when nobody else touched the list", async () => {
    const updateView = vi.fn(() => Promise.resolve(opened));
    answers.dnsApi = { listViews: reads(opened, opened), updateView };
    open(<ViewModal groupId="g-1" view={opened} onClose={() => {}} />);
    const first = await screen.findByDisplayValue(/10\.133\.0\.0\/16/);
    fireEvent.change(first, {
      target: { value: "10.136.0.0/16\n10.134.0.0/16" },
    });
    save();
    await waitFor(() => expect(updateView).toHaveBeenCalled());
  });
});

describe("Edit DNS server (#5179)", () => {
  const opened = {
    id: "s-1",
    group_id: "g-1",
    name: "ns1",
    driver: "bind9",
    host: "10.0.0.1",
    port: 53,
    api_port: null,
    roles: ["authoritative"],
    notes: "n",
    is_enabled: true,
    is_primary: false,
    has_credentials: false,
  } as unknown as DNSServer;
  const later = { ...opened, roles: ["authoritative", "recursive"] };

  it("refuses a roles Save when another client changed the roles", async () => {
    const updateServer = vi.fn(() => Promise.resolve(later));
    answers.dnsApi = {
      listServers: reads(opened, later as DNSServer),
      listGroups: () => Promise.resolve([]),
      updateServer,
    };
    open(<ServerModal groupId="g-1" server={opened} onClose={() => {}} />);
    const roles = await screen.findByDisplayValue("authoritative");
    fireEvent.change(roles, { target: { value: "recursive" } });
    save();
    expect(await screen.findByText(/Roles changed since/)).toBeTruthy();
    expect(updateServer).not.toHaveBeenCalled();
  });
});

describe("Edit zone (#5179)", () => {
  const opened = {
    id: "z-1",
    group_id: "g-1",
    name: "fwd.example.",
    zone_type: "forward",
    kind: "forward",
    view_id: null,
    primary_ns: "",
    admin_email: "",
    ttl: 3600,
    forwarders: ["10.0.0.1", "10.0.0.2"],
    forward_only: true,
    forward_transport: "do53",
    masters: [],
  } as unknown as DNSZone;
  const later = {
    ...opened,
    forwarders: ["10.0.0.1", "10.0.0.2", "10.0.0.3"],
  } as DNSZone;

  it("refuses a forwarders Save when another client changed the list", async () => {
    const updateZone = vi.fn(() => Promise.resolve(later));
    answers.dnsApi = {
      listZones: reads(opened, later),
      listViews: () => Promise.resolve([]),
      listGroups: () => Promise.resolve([]),
      updateZone,
    };
    open(
      <ZoneModal groupId="g-1" views={[]} zone={opened} onClose={() => {}} />,
    );
    const f = await screen.findByDisplayValue(/10\.0\.0\.1/);
    fireEvent.change(f, { target: { value: "10.0.0.9\n10.0.0.2" } });
    save();
    expect(await screen.findByText(/Forwarders changed since/)).toBeTruthy();
    expect(updateZone).not.toHaveBeenCalled();
  });
});
