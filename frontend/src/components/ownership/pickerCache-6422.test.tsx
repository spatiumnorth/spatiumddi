/**
 * @vitest-environment jsdom
 *
 * The Roles / Time-bound grant resource picker and the ownership fields and
 * chips each list customers, sites and providers, and keep the answer in
 * different shapes. Under one query key, whichever came second was handed the
 * other's: the page was replaced by the error page, or a field came up empty
 * (#6422). Both orders are checked, on one query cache as a sidebar link does.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { ReactNode } from "react";

import {
  CustomerChip,
  CustomerPicker,
  ProviderChip,
  ProviderPicker,
  SiteChip,
  SitePicker,
} from "./pickers";
import { ResourceIdPicker } from "./ResourceIdPicker";

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));
vi.mock("@/hooks/useTenantUser", () => ({ useTenantUser: () => false }));
vi.mock("@/hooks/usePermissions", () => ({
  usePermissions: () => ({ can: () => true, hasAnyGrantFor: () => true }),
}));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const page = (row: object) => async () => ({
    items: [row],
    total: 1,
    limit: 500,
    offset: 0,
  });
  return {
    ...actual,
    customersApi: { list: page({ id: "c1", name: "Acme" }) },
    sitesApi: { list: page({ id: "s1", name: "Head Office", code: null }) },
    providersApi: {
      list: page({ id: "p1", name: "Transit Co", kind: "transit" }),
    },
  };
});

afterEach(cleanup);

const noop = () => {};

const CASES: {
  type: string;
  id: string;
  name: string;
  field: ReactNode;
  chip: ReactNode;
}[] = [
  {
    type: "customer",
    id: "c1",
    name: "Acme",
    field: <CustomerPicker value="c1" onChange={noop} />,
    chip: <CustomerChip customerId="c1" />,
  },
  {
    type: "site",
    id: "s1",
    name: "Head Office",
    field: <SitePicker value="s1" onChange={noop} />,
    chip: <SiteChip siteId="s1" />,
  },
  {
    type: "provider",
    id: "p1",
    name: "Transit Co",
    field: <ProviderPicker value="p1" onChange={noop} />,
    chip: <ProviderChip providerId="p1" />,
  },
];

function onOneCache() {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return (ui: ReactNode) => {
    cleanup();
    render(<QueryClientProvider client={client}>{ui}</QueryClientProvider>);
  };
}

describe.each(CASES)("$type lists (#6422)", ({ type, name, field, chip }) => {
  const dialog = (
    <ResourceIdPicker resourceType={type} value={null} onChange={noop} />
  );
  const offered = () =>
    screen.findByRole("option", { name: new RegExp(`^${name}`) });

  it.each([
    ["field", field],
    ["chip", chip],
  ])("the role dialog lists them after a %s did", async (kind, first) => {
    const show = onOneCache();
    show(first);
    if (kind === "field") await offered();
    else await screen.findByText(name);
    show(dialog);
    expect(await offered()).toBeTruthy();
  });

  it("a field and a chip name them after the role dialog did", async () => {
    const show = onOneCache();
    show(dialog);
    await offered();
    show(field);
    expect(await offered()).toBeTruthy();
    show(dialog);
    await offered();
    show(chip);
    expect(await screen.findByText(name)).toBeTruthy();
  });
});
