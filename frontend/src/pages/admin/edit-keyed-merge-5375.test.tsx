/**
 * @vitest-environment jsdom
 *
 * Edit IPAM Template merges tags / custom fields per key at Save (#5375).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { IPAMTemplate } from "@/lib/api";

const base = {
  id: "t1",
  name: "tpl",
  description: "d",
  applies_to: "subnet",
  tags: { a: "1" },
  custom_fields: { cf: "x" },
  dns_group_id: null,
  dns_zone_id: null,
  dns_additional_zone_ids: null,
  dhcp_group_id: null,
  ddns_enabled: false,
  ddns_hostname_policy: "client_or_generated",
  ddns_domain_override: null,
  ddns_ttl: null,
  child_layout: null,
  applied_count: 0,
  created_at: "",
  modified_at: "",
} as IPAMTemplate;

let stored: IPAMTemplate | Error = base;
let opens = 0;
const updateTemplate = vi.fn((_id: string, _b: unknown) =>
  Promise.resolve(base),
);

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    ipamApi: {
      listTemplates: () => Promise.resolve([base]),
      // first read = dialog open; later reads = the Save's re-read
      getTemplate: () => {
        opens += 1;
        if (opens === 1) return Promise.resolve(base);
        return stored instanceof Error
          ? Promise.reject(stored)
          : Promise.resolve(stored);
      },
      updateTemplate: (id: string, b: unknown) => updateTemplate(id, b),
    },
    dnsApi: { listGroups: () => Promise.resolve([]) },
    dhcpApi: { listGroups: () => Promise.resolve([]) },
  };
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

const { IPAMTemplatesPage } = await import("./IPAMTemplatesPage");

beforeEach(() => {
  opens = 0;
  stored = base;
});
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

async function openEdit() {
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter>
        <IPAMTemplatesPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  fireEvent.click(await screen.findByLabelText("Edit template tpl"));
  await screen.findByDisplayValue("d");
}

function setTags(v: unknown) {
  fireEvent.click(screen.getByRole("tab", { name: /Stamp values/ }));
  fireEvent.change(
    screen.getByLabelText("Tags (JSON object)", { exact: false }),
    { target: { value: JSON.stringify(v) } },
  );
}
function setCfs(v: unknown) {
  fireEvent.click(screen.getByRole("tab", { name: /Stamp values/ }));
  fireEvent.change(
    screen.getByLabelText("Custom fields (JSON object)", { exact: false }),
    { target: { value: JSON.stringify(v) } },
  );
}
const save = () =>
  fireEvent.click(screen.getByRole("button", { name: /^save/i }));

describe("#5375", () => {
  it("keeps a tag another client added when this Save changed a different tag", async () => {
    await openEdit();
    stored = { ...base, tags: { a: "1", theirs: "t" } } as IPAMTemplate;
    setTags({ a: "2" });
    save();
    await waitFor(() => expect(updateTemplate).toHaveBeenCalled());
    expect(updateTemplate).toHaveBeenCalledWith("t1", {
      tags: { a: "2", theirs: "t" },
    });
  });

  it("refuses with words when both changed the same tag", async () => {
    await openEdit();
    stored = { ...base, tags: { a: "theirs" } } as IPAMTemplate;
    setTags({ a: "mine" });
    save();
    expect(await screen.findByText(/changed by someone else/)).toBeTruthy();
    expect(updateTemplate).not.toHaveBeenCalled();
  });

  it("sends nothing for tags when only the description changed", async () => {
    await openEdit();
    stored = { ...base, tags: { a: "1", theirs: "t" } } as IPAMTemplate;
    fireEvent.change(screen.getByDisplayValue("d"), {
      target: { value: "e" },
    });
    save();
    await waitFor(() => expect(updateTemplate).toHaveBeenCalled());
    expect(updateTemplate).toHaveBeenCalledWith("t1", { description: "e" });
  });

  it("says so when the template was deleted meanwhile", async () => {
    await openEdit();
    stored = new Error("Template not found");
    setTags({ a: "2" });
    save();
    expect(await screen.findByText(/not found/i)).toBeTruthy();
    expect(updateTemplate).not.toHaveBeenCalled();
  });

  it("keeps a custom field another client added when this Save changed a different one", async () => {
    await openEdit();
    stored = {
      ...base,
      custom_fields: { cf: "x", theirs: "t" },
    } as IPAMTemplate;
    setCfs({ cf: "y" });
    save();
    await waitFor(() => expect(updateTemplate).toHaveBeenCalled());
    expect(updateTemplate).toHaveBeenCalledWith("t1", {
      custom_fields: { cf: "y", theirs: "t" },
    });
  });

  it("refuses with words when both changed the same custom field", async () => {
    await openEdit();
    stored = { ...base, custom_fields: { cf: "theirs" } } as IPAMTemplate;
    setCfs({ cf: "mine" });
    save();
    expect(await screen.findByText(/changed by someone else/)).toBeTruthy();
    expect(updateTemplate).not.toHaveBeenCalled();
  });
});
