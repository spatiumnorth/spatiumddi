/**
 * @vitest-environment jsdom
 *
 * The shown tool, zone, group, server, space and tab were told by colour
 * alone (#5991).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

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

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { NetworkToolsPage } = await import("./tools/NetworkToolsPage");
const { DNSPage, ZoneTreeRows } = await import("./dns/DNSPage");
const { DHCPPage } = await import("./dhcp/DHCPPage");
const { IPAMPage } = await import("./ipam/IPAMPage");
const { MulticastGroupsPage } = await import("./network/MulticastGroupsPage");

function show(ui: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
  sessionStorage.clear();
  localStorage.clear();
});

const current = (el: Element) => el.getAttribute("aria-current");
// The first match is the list's own entry; the panel repeats the name after it.
const button = (text: string) =>
  screen.getAllByText(text)[0].closest("button")!;
const ok = (v: unknown) => () => Promise.resolve(v);

// Two of each: a lone group or space is selected on opening (#5069).
const GROUPS = [
  { id: "g1", name: "edge-group", group_type: "internal" },
  { id: "g2", name: "core-group", group_type: "internal" },
];

describe("the shown entry says it is shown (#5991)", () => {
  it("Network Tools tool list", () => {
    show(<NetworkToolsPage />);
    expect(current(button("Ping"))).toBe("page");
    fireEvent.click(button("MAC vendor"));
    expect(current(button("MAC vendor"))).toBe("page");
    expect(current(button("Ping"))).toBeNull();
  });

  it("DNS zone tree", async () => {
    const zones = [
      { id: "a", name: "alpha.test" },
      { id: "b", name: "beta.test" },
    ];
    answers.dnsApi = { listZones: ok(zones), listViews: ok([]) };
    show(
      <ZoneTreeRows groupId="g1" selectedZoneId="a" onSelectZone={() => {}} />,
    );
    fireEvent.click(await screen.findByRole("button", { name: "Expand test" }));
    expect(current(button("alpha.test"))).toBe("page");
    expect(current(button("beta.test"))).toBeNull();
  });

  it("DNS server group", async () => {
    answers.dnsApi = { listGroups: ok(GROUPS) };
    show(<DNSPage />);
    await screen.findByText("edge-group");
    expect(current(button("edge-group"))).toBeNull();
    fireEvent.click(button("edge-group"));
    expect(current(button("edge-group"))).toBe("page");
    expect(current(button("core-group"))).toBeNull();
  });

  it("DHCP sidebar group, server and ungrouped server", async () => {
    answers.dhcpApi = {
      listGroups: ok(GROUPS),
      listServers: ok([
        { id: "s1", name: "kea-one", server_group_id: "g1" },
        { id: "s2", name: "kea-loose", server_group_id: null },
      ]),
    };
    show(<DHCPPage />);
    await screen.findByText("kea-loose");
    const group = button("edge-group");
    fireEvent.click(group);
    expect(current(group)).toBe("page");
    const server = button("kea-one");
    fireEvent.click(server);
    expect(current(server)).toBe("page");
    expect(current(group)).toBeNull();
    const loose = button("kea-loose");
    fireEvent.click(loose);
    expect(current(loose)).toBe("page");
    expect(current(server)).toBeNull();
  });

  it("DHCP group toggle names its group and state (#5993)", async () => {
    answers.dhcpApi = { listGroups: ok(GROUPS), listServers: ok([]) };
    show(<DHCPPage />);
    const closed = await screen.findByRole("button", {
      name: "Expand edge-group",
    });
    expect(closed.getAttribute("aria-expanded")).toBe("false");
    fireEvent.click(closed);
    expect(
      screen
        .getByRole("button", { name: "Collapse edge-group" })
        .getAttribute("aria-expanded"),
    ).toBe("true");
  });

  it("IPAM space toggle names its space and state (#5993)", async () => {
    answers.ipamApi = {
      listSpaces: ok([
        { id: "e1", name: "one-space" },
        { id: "e2", name: "two-space" },
      ]),
    };
    show(<IPAMPage />);
    const toggle = await screen.findByRole("button", {
      name: /^(Expand|Collapse) one-space$/,
    });
    const was = toggle.getAttribute("aria-expanded");
    fireEvent.click(toggle);
    expect(toggle.getAttribute("aria-expanded")).toBe(
      was === "true" ? "false" : "true",
    );
    expect(toggle.getAttribute("aria-label")).toBe(
      `${was === "true" ? "Expand" : "Collapse"} one-space`,
    );
  });

  it("IPAM space", async () => {
    answers.ipamApi = {
      listSpaces: ok([
        { id: "e1", name: "one-space" },
        { id: "e2", name: "two-space" },
      ]),
    };
    show(<IPAMPage />);
    await screen.findByText("one-space");
    fireEvent.click(button("one-space"));
    expect(current(button("one-space"))).toBe("page");
    expect(current(button("two-space"))).toBeNull();
  });

  it("Multicast tabs", () => {
    show(<MulticastGroupsPage />);
    const tab = (name: string) => screen.getByRole("tab", { name });
    expect(tab("Groups").getAttribute("aria-selected")).toBe("true");
    fireEvent.click(tab("Domains"));
    expect(tab("Domains").getAttribute("aria-selected")).toBe("true");
    expect(tab("Groups").getAttribute("aria-selected")).toBe("false");
  });
});
