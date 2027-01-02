/**
 * @vitest-environment jsdom
 *
 * The template editor keeps a stored server group selected when the role may
 * not list the groups, instead of drawing "none" over it, and does not ask
 * for a list it would be refused (#6389).
 */
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { IPAMTemplate } from "@/lib/api";

let grants: unknown[] = [];
let tenant = false;
const dnsGroups = vi.fn();
const dhcpGroups = vi.fn();
const update = vi.fn();

const template = {
  id: "t1",
  name: "tpl",
  description: "",
  applies_to: "subnet",
  tags: {},
  custom_fields: {},
  dns_group_id: "dns-1",
  dns_zone_id: null,
  dns_additional_zone_ids: null,
  dhcp_group_id: "dhcp-1",
  ddns_enabled: false,
  ddns_hostname_policy: null,
  ddns_domain_override: null,
  ddns_ttl: null,
  child_layout: null,
  applied_count: 0,
} as unknown as IPAMTemplate;

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      myPermissions: () => Promise.resolve({ is_superadmin: false, grants }),
      me: () => Promise.resolve({ is_tenant_user: tenant }),
    },
    dnsApi: { ...actual.dnsApi, listGroups: () => dnsGroups() },
    dhcpApi: { ...actual.dhcpApi, listGroups: () => dhcpGroups() },
    ipamApi: {
      ...actual.ipamApi,
      listTemplates: () => Promise.resolve([template]),
      getTemplate: () => Promise.resolve(template),
      updateTemplate: (id: string, body: unknown) => {
        update(id, body);
        return Promise.resolve(template);
      },
    },
  };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { IPAMTemplatesPage } = await import("./IPAMTemplatesPage");

beforeEach(() => {
  tenant = false;
  dnsGroups.mockReset().mockResolvedValue([{ id: "dns-1", name: "Inside" }]);
  dhcpGroups.mockReset().mockResolvedValue([{ id: "dhcp-1", name: "Office" }]);
  update.mockReset();
});
afterEach(cleanup);

const writer = {
  action: "admin",
  resource_type: "manage_ipam_templates",
  resource_id: null,
};

async function openStampTab() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <IPAMTemplatesPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  await waitFor(() =>
    expect(
      (
        screen.getByRole("button", {
          name: "Edit template tpl",
        }) as HTMLButtonElement
      ).disabled,
    ).toBeFalsy(),
  );
  fireEvent.click(screen.getByRole("button", { name: "Edit template tpl" }));
  fireEvent.click(await screen.findByRole("tab", { name: "Stamp values" }));
}

const picker = (label: string) =>
  screen.getByLabelText(label) as HTMLSelectElement;
const shown = (label: string) => picker(label).selectedOptions[0]?.textContent;

describe("template editor server group pickers", () => {
  it("keeps the stored groups and asks for no list it may not read", async () => {
    grants = [writer];
    await openStampTab();
    expect(shown("DNS server group")).toBe("(current group)");
    expect(shown("DHCP server group")).toBe("(current group)");
    expect(picker("DNS server group").value).toBe("dns-1");
    expect(picker("DHCP server group").value).toBe("dhcp-1");
    expect(dnsGroups).not.toHaveBeenCalled();
    expect(dhcpGroups).not.toHaveBeenCalled();
  });

  it("leaves the stored groups out of a save that did not touch them", async () => {
    grants = [writer];
    await openStampTab();
    fireEvent.click(screen.getByRole("tab", { name: "General" }));
    fireEvent.change(screen.getByLabelText("Description"), {
      target: { value: "new" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(update).toHaveBeenCalled());
    expect(update.mock.calls[0][1]).toEqual({ description: "new" });
  });

  it("can take a group off and put it back", async () => {
    grants = [writer];
    await openStampTab();
    fireEvent.change(picker("DNS server group"), { target: { value: "" } });
    expect(shown("DNS server group")).toBe("— none —");
    fireEvent.change(picker("DNS server group"), {
      target: { value: "dns-1" },
    });
    expect(shown("DNS server group")).toBe("(current group)");
  });

  it("names the groups for a role that may list them", async () => {
    grants = [
      writer,
      { action: "read", resource_type: "dns_group", resource_id: null },
      { action: "read", resource_type: "dhcp_server", resource_id: null },
    ];
    await openStampTab();
    await waitFor(() => expect(shown("DNS server group")).toBe("Inside"));
    await waitFor(() => expect(shown("DHCP server group")).toBe("Office"));
    expect(document.body.textContent).not.toContain("(current group)");
  });

  it("names the groups in the list, or says there is one", async () => {
    grants = [
      writer,
      { action: "read", resource_type: "dns_group", resource_id: null },
    ];
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <IPAMTemplatesPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(await screen.findByRole("cell", { name: "Inside" })).toBeTruthy();
    expect(screen.getByRole("cell", { name: "(current group)" })).toBeTruthy();
    expect(dhcpGroups).not.toHaveBeenCalled();
  });

  it("asks for neither list as a tenant user whose role grants both", async () => {
    tenant = true;
    grants = [{ action: "read", resource_type: "*", resource_id: null }];
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    // The app has the caller's identity before it draws a page.
    qc.setQueryData(["auth-me"], { is_tenant_user: true });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <IPAMTemplatesPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    await screen.findByRole("cell", { name: "tpl" });
    await new Promise((r) => setTimeout(r, 100));
    expect(dnsGroups).not.toHaveBeenCalled();
    expect(dhcpGroups).not.toHaveBeenCalled();
  });
});
