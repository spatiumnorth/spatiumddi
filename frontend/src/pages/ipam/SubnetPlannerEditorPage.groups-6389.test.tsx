/**
 * @vitest-environment jsdom
 *
 * A subnet plan node keeps its server groups selected when the role may not
 * list them, instead of drawing "inherit" over them, and asks for no list it
 * would be refused (#6389).
 */
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { PlanNode } from "@/lib/api";

let grants: unknown[] = [];
const dnsGroups = vi.fn();
const dhcpGroups = vi.fn();

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      myPermissions: () => Promise.resolve({ is_superadmin: false, grants }),
      me: () => Promise.resolve({ is_tenant_user: false }),
    },
    dnsApi: { ...actual.dnsApi, listGroups: () => dnsGroups() },
    dhcpApi: { ...actual.dhcpApi, listGroups: () => dhcpGroups() },
  };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { PropertiesPanel } = await import("./SubnetPlannerEditorPage");

const node = {
  id: "n1",
  network: "10.0.0.0/24",
  name: "root",
  description: "",
  kind: "subnet",
  dns_group_id: "dns-1",
  dhcp_server_group_id: "dhcp-1",
  children: [],
} as PlanNode;

beforeEach(() => {
  dnsGroups.mockReset().mockResolvedValue([{ id: "dns-1", name: "Inside" }]);
  dhcpGroups.mockReset().mockResolvedValue([{ id: "dhcp-1", name: "Office" }]);
});
afterEach(cleanup);

function show() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <PropertiesPanel
        node={node}
        isRoot={false}
        readOnly={false}
        onChange={() => {}}
      />
    </QueryClientProvider>,
  );
}

const shown = () =>
  (screen.getAllByRole("combobox") as HTMLSelectElement[]).map(
    (s) => s.selectedOptions[0]?.textContent,
  );

describe("subnet plan server group pickers", () => {
  it("keep the stored groups and ask for no list they may not read", async () => {
    grants = [];
    show();
    await act(async () => {
      await new Promise((r) => setTimeout(r, 100));
    });
    expect(shown()).toEqual(["(current group)", "(current group)"]);
    expect(dnsGroups).not.toHaveBeenCalled();
    expect(dhcpGroups).not.toHaveBeenCalled();
  });

  it("name the groups for a role that may list them", async () => {
    grants = [
      { action: "read", resource_type: "dns_group", resource_id: null },
      { action: "read", resource_type: "dhcp_server", resource_id: null },
    ];
    show();
    await waitFor(() => expect(shown()).toEqual(["Inside", "Office"]));
  });
});
