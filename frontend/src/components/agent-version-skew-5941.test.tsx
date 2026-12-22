/**
 * @vitest-environment jsdom
 *
 * #5941 — which DNS / DHCP agents run another release than the control plane:
 * the list column and filter, and the one-line summary that links to it.
 */
import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, useLocation } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AgentVersionCell } from "@/components/AgentVersionCell";
import { AgentVersionSkewList } from "@/components/AgentVersionSkewList";
import { AgentVersionSummary } from "@/components/AgentVersionSummary";
import { countSkew, skewSummaryText } from "@/lib/agentVersionSkew";
import {
  dhcpApi,
  versionApi,
  type DHCPServer,
  type DHCPServerGroup,
  type DNSServer,
  type VersionInfo,
  type VersionSkew,
} from "@/lib/api";
import { DHCPPage, GroupServersList } from "@/pages/dhcp/DHCPPage";

vi.mock("@/hooks/usePermissions", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/hooks/usePermissions")>()),
  usePermissions: () => ({ isSuperadmin: true, can: () => true }),
}));

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  window.sessionStorage.clear();
});

function rows(...skews: VersionSkew[]) {
  return skews.map((version_skew, i) => ({
    id: `${version_skew}-${i}`,
    name: `srv-${version_skew}-${i}`,
    driver: "kea",
    host: "h",
    port: 67,
    status: "active",
    roles: [],
    agent_version:
      version_skew === "not_applicable" ? null : `v-${version_skew}`,
    version_skew,
  }));
}

function Where() {
  const { search } = useLocation();
  return <output data-testid="search">{search}</output>;
}

function show(ui: React.ReactNode, url = "/dhcp") {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[url]}>
        {ui}
        <Where />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("the count", () => {
  it("leaves out agentless servers and words the difference", () => {
    const counts = countSkew(
      rows("behind", "behind", "same", "unknown", "not_applicable"),
    );
    expect(counts).toEqual({ agents: 4, behind: 2, ahead: 0 });
    expect(skewSummaryText(counts, "1.2.0")).toBe(
      "2 of 4 agents are behind 1.2.0",
    );
    expect(skewSummaryText({ agents: 3, behind: 1, ahead: 1 }, "1.2.0")).toBe(
      "1 of 3 agents is behind 1.2.0, 1 ahead",
    );
    expect(skewSummaryText({ agents: 3, behind: 0, ahead: 2 }, "1.2.0")).toBe(
      "2 of 3 agents are ahead of 1.2.0",
    );
    expect(
      skewSummaryText({ agents: 3, behind: 0, ahead: 0 }, "1.2.0"),
    ).toBeNull();
  });
});

describe("the version column", () => {
  it.each([
    ["behind", "v-behind", true],
    ["ahead", "v-ahead", true],
    ["same", "v-same", false],
    ["unknown", "v-unknown", false],
    ["not_applicable", "—", false],
  ] as const)("%s", (skew, shown, badged) => {
    show(<AgentVersionCell server={rows(skew)[0]} />);
    const cell = screen.getByTestId("agent-version-cell");
    expect(cell.textContent).toBe(`Agent${shown}${badged ? skew : ""}`);
  });
});

describe("the summary", () => {
  it("links each kind that differs to its filtered list", async () => {
    vi.spyOn(versionApi, "get").mockResolvedValue({
      version: "1.2.0",
    } as VersionInfo);
    show(
      <AgentVersionSummary
        dnsServers={rows("same", "behind") as unknown as DNSServer[]}
        dhcpServers={rows("same") as unknown as DHCPServer[]}
      />,
    );
    expect(
      await screen.findByText("1 of 3 agents is behind 1.2.0"),
    ).toBeTruthy();
    expect(
      screen.getByRole("link", { name: "DNS (1)" }).getAttribute("href"),
    ).toBe("/dns?version=differs");
    expect(screen.queryByRole("link", { name: /DHCP/ })).toBeNull();
  });
});

describe("the DHCP server list", () => {
  const list = (
    <GroupServersList
      servers={rows("same", "behind") as unknown as DHCPServer[]}
      onAddServer={() => {}}
      onSelectServer={() => {}}
      onEditServer={() => {}}
      onDeleteServer={() => {}}
    />
  );

  it("filters on 'version differs' and keeps it in the URL", async () => {
    show(list);
    expect(screen.getAllByTestId("agent-version-cell")).toHaveLength(2);
    await userEvent.click(
      screen.getByRole("button", { name: "Version differs" }),
    );
    expect(screen.queryByText("srv-same-0")).toBeNull();
    expect(screen.getByText("srv-behind-1")).toBeTruthy();
    expect(screen.getByTestId("search").textContent).toBe("?version=differs");
  });

  it("opens filtered from a summary's link", () => {
    show(list, "/dhcp?version=differs");
    expect(
      screen
        .getByRole("button", { name: "Version differs" })
        .getAttribute("aria-pressed"),
    ).toBe("true");
    expect(screen.queryByText("srv-same-0")).toBeNull();
  });
});

describe("the fleet-wide list", () => {
  it("shows only differing agents, with their group", async () => {
    const onOpenGroup = vi.fn();
    show(
      <AgentVersionSkewList
        kind="DNS"
        servers={rows("same", "behind", "unknown").map((s) => ({
          ...s,
          groupId: "g1",
          groupName: "edge",
        }))}
        loading={false}
        onOpenGroup={onOpenGroup}
        onClear={() => {}}
      />,
    );
    expect(screen.getAllByRole("listitem")).toHaveLength(1);
    await userEvent.click(screen.getByRole("button", { name: "edge" }));
    expect(onOpenGroup).toHaveBeenCalledWith("g1");
  });
});

describe("opening a group from a summary's link", () => {
  // The whole DHCP page: slow to render while the other files run too.
  it(
    "shows the group's servers, not the tab it was left on",
    { timeout: 15_000 },
    async () => {
      window.sessionStorage.setItem(
        "dhcp.group.g1.tab",
        JSON.stringify("scopes"),
      );
      // What the page itself remembers on arriving, which keeps a lone group
      // from being selected for the operator.
      window.sessionStorage.setItem(
        "spatium.lastUrl.dhcp",
        "/dhcp?version=differs",
      );
      vi.spyOn(dhcpApi, "listGroups").mockResolvedValue([
        {
          id: "g1",
          name: "edge",
          // Kea members: the group page has its tabs only then.
          kea_member_count: 2,
          servers: [],
        } as unknown as DHCPServerGroup,
      ]);
      vi.spyOn(dhcpApi, "listServers").mockResolvedValue(
        rows("same", "behind").map((r) => ({
          ...r,
          server_group_id: "g1",
        })) as unknown as DHCPServer[],
      );
      show(<DHCPPage />, "/dhcp?version=differs");
      const row = await screen.findByRole("listitem", {}, { timeout: 8000 });
      await userEvent.click(within(row).getByRole("button", { name: "edge" }));
      // The group's server rows, filtered: not its Scopes tab. (The sidebar
      // tree names every server, so count the rows.)
      const shown = await screen.findAllByTitle(
        "Click to view details",
        {},
        { timeout: 8000 },
      );
      expect(shown).toHaveLength(1);
      expect(shown[0].textContent).toContain("srv-behind-1");
      expect(screen.getByTestId("search").textContent).toContain("group=g1");
    },
  );
});
