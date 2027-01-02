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
import type { DNSServer, DNSServerOptions, DNSView, DNSZone } from "@/lib/api";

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
      hasAnyGrantFor: () => true,
      isSuperadmin: true,
      isLoading: false,
    }),
  };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { ServerModal, ZoneModal, ViewModal, OptionsTab } =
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
    // #5336 — roles are editable only on agentless drivers; an agent-managed
    // server reports its own, so the put-back check is exercised on one.
    driver: "windows_dns",
    is_agentless: true,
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

describe("Edit zone, masters (#5179)", () => {
  const opened = {
    id: "z-2",
    group_id: "g-1",
    name: "sec.example.",
    zone_type: "secondary",
    kind: "forward",
    view_id: null,
    primary_ns: "",
    admin_email: "",
    ttl: 3600,
    forwarders: [],
    masters: ["10.1.0.1", "10.1.0.2"],
  } as unknown as DNSZone;
  const later = {
    ...opened,
    masters: ["10.1.0.1", "10.1.0.2", "10.1.0.3"],
  } as DNSZone;

  it("refuses a masters Save when another client changed the list", async () => {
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
    const m = await screen.findByDisplayValue(/10\.1\.0\.1/);
    fireEvent.change(m, { target: { value: "10.1.0.9\n10.1.0.2" } });
    save();
    expect(await screen.findByText(/Masters changed since/)).toBeTruthy();
    expect(updateZone).not.toHaveBeenCalled();
  });
});

describe("Group Options tab (#5179)", () => {
  const stored = {
    forwarders: ["192.0.2.53"],
    forward_policy: "first",
    recursion_enabled: false,
    allow_recursion: ["localhost"],
    dnssec_validation: "auto",
    notify_enabled: "yes",
    allow_query: ["any"],
    allow_transfer: ["none"],
    query_log_enabled: false,
    response_log_enabled: false,
    query_log_sample_rate: 1,
    query_log_channel: "file",
    query_log_file: "/var/log/named/queries.log",
    query_log_severity: "info",
    rrl_enabled: false,
    rrl_responses_per_second: 15,
    rrl_window: 15,
    rrl_slip: 2,
    rrl_exempt_clients: [],
    rrl_log_only: false,
    minimal_responses: false,
    dnsdist_enabled: false,
    dnsdist_action: "truncate",
    dnsdist_dynblock_seconds: 60,
    dot_enabled: false,
    dot_port: 853,
    doh_enabled: false,
    doh_port: 443,
    doh_path: "/dns-query",
    forward_transport: "do53",
    forward_tls_verify: true,
    trust_anchors: [],
  } as unknown as DNSServerOptions;
  const pending = () => new Promise<never>(() => {});

  /** getOptions answers each call in turn; the last answer repeats. */
  function sequence(...steps: (() => Promise<DNSServerOptions>)[]) {
    let n = 0;
    return () => steps[Math.min(n++, steps.length - 1)]();
  }
  const ok = (o: DNSServerOptions) => () => Promise.resolve({ ...o });

  async function editForwarders(from: RegExp, to: string) {
    const f = await screen.findByDisplayValue(from);
    fireEvent.change(f, { target: { value: to } });
  }
  const saveOptions = () =>
    fireEvent.click(screen.getByRole("button", { name: /^Save/ }));

  it("refuses a forwarders Save when another client changed the list, and reloads on request", async () => {
    const later = {
      ...stored,
      forwarders: ["192.0.2.53", "192.0.2.54"],
    } as DNSServerOptions;
    const updateOptions = vi.fn(() => Promise.resolve(later));
    answers.dnsApi = {
      getOptions: sequence(ok(stored), ok(later)),
      updateOptions,
    };
    open(<OptionsTab groupId="g-1" />);
    await editForwarders(/^192\.0\.2\.53$/, "192.0.2.99");
    saveOptions();
    expect(await screen.findByText(/Forwarders changed since/)).toBeTruthy();
    expect(updateOptions).not.toHaveBeenCalled();
    fireEvent.click(
      screen.getByRole("button", { name: "Load current options" }),
    );
    expect(
      await screen.findByDisplayValue(/192\.0\.2\.53\s+192\.0\.2\.54/),
    ).toBeTruthy();
    expect(screen.queryByText(/Forwarders changed since/)).toBeNull();
  });

  it("does not refuse a Save whose list moved only by this tab's own earlier Save", async () => {
    const mine = { ...stored, forwarders: ["192.0.2.99"] } as DNSServerOptions;
    const updateOptions = vi.fn(() => Promise.resolve({ ...mine }));
    answers.dnsApi = {
      // fill, first Save's re-read, the refetch after it (still pending when
      // the operator edits again), the second Save's re-read.
      getOptions: sequence(ok(stored), ok(stored), pending, ok(mine)),
      updateOptions,
    };
    open(<OptionsTab groupId="g-1" />);
    await editForwarders(/^192\.0\.2\.53$/, "192.0.2.99");
    saveOptions();
    await waitFor(() => expect(updateOptions).toHaveBeenCalledTimes(1));
    await editForwarders(/^192\.0\.2\.99$/, "192.0.2.99\n192.0.2.98");
    saveOptions();
    await waitFor(() => expect(updateOptions).toHaveBeenCalledTimes(2));
    expect(updateOptions).toHaveBeenLastCalledWith("g-1", {
      forwarders: ["192.0.2.99", "192.0.2.98"],
    });
    expect(screen.queryByText(/changed since/)).toBeNull();
  });
  it("refills the tab from its own Save's answer, so the next Save does not put back another client's list", async () => {
    // Another client added 192.0.2.54 after this tab filled. This tab's
    // allow-query Save answers the stored row, which carries that forwarder.
    const later = {
      ...stored,
      forwarders: ["192.0.2.53", "192.0.2.54"],
    } as DNSServerOptions;
    const afterFirst = {
      ...later,
      allow_query: ["10.0.0.0/8"],
    } as DNSServerOptions;
    const updateOptions = vi
      .fn()
      .mockImplementationOnce(() => Promise.resolve({ ...afterFirst }))
      .mockImplementation(() =>
        Promise.resolve({ ...afterFirst, allow_transfer: ["10.0.0.1"] }),
      );
    answers.dnsApi = {
      getOptions: sequence(ok(stored), ok(later), ok(afterFirst)),
      updateOptions,
    };
    open(<OptionsTab groupId="g-1" />);
    fireEvent.change(await screen.findByDisplayValue("any"), {
      target: { value: "10.0.0.0/8" },
    });
    saveOptions();
    await waitFor(() => expect(updateOptions).toHaveBeenCalledTimes(1));
    expect(updateOptions).toHaveBeenLastCalledWith("g-1", {
      allow_query: ["10.0.0.0/8"],
    });
    expect(
      await screen.findByDisplayValue(/192\.0\.2\.53\s+192\.0\.2\.54/),
    ).toBeTruthy();
    fireEvent.change(screen.getByDisplayValue("none"), {
      target: { value: "10.0.0.1" },
    });
    saveOptions();
    await waitFor(() => expect(updateOptions).toHaveBeenCalledTimes(2));
    expect(updateOptions).toHaveBeenLastCalledWith("g-1", {
      allow_transfer: ["10.0.0.1"],
    });
  });
});
