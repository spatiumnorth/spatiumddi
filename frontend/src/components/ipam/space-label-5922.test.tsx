/**
 * @vitest-environment jsdom
 *
 * A space picker option names the tenant that owns the space, so a tenant's
 * "Corporate" and the install's own are told apart (#5922).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { spaceOptionLabel } from "./space-label";

vi.mock("@/hooks/useModuleOn", () => ({ useModuleOn: () => true }));
vi.mock("@/hooks/usePermissions", () => ({
  usePermissions: () => ({ isSuperadmin: true }),
}));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const space = (id: string, name: string, tenant_id: string | null) => ({
    id,
    name,
    tenant_id,
  });
  return {
    ...actual,
    ipamApi: {
      ...actual.ipamApi,
      listSpaces: () =>
        Promise.resolve([
          space("s1", "Corporate", null),
          space("s2", "Corporate", "t1"),
        ]),
    },
    tenantsApi: {
      ...actual.tenantsApi,
      list: () => Promise.resolve([{ id: "t1", name: "Acme" }]),
    },
  };
});

const { IPSpacePicker } = await import("./space-picker");

afterEach(cleanup);

describe("spaceOptionLabel", () => {
  const names = new Map([["t1", "Acme"]]);
  it("adds the tenant when the space has one", () => {
    expect(
      spaceOptionLabel({ name: "Corporate", tenant_id: "t1" }, names),
    ).toBe("Corporate — tenant: Acme");
  });
  it("leaves an install-wide space as its bare name", () => {
    expect(
      spaceOptionLabel({ name: "Corporate", tenant_id: null }, names),
    ).toBe("Corporate");
  });
});

describe("spaceOptionLabel without tenant names", () => {
  const twins = [
    { id: "a", name: "Corporate" },
    { id: "b", name: "Corporate" },
  ];
  it("marks an ambiguous tenant space without naming the tenant", () => {
    expect(
      spaceOptionLabel(
        { name: "Corporate", tenant_id: "12345678-aaaa" },
        new Map(),
        twins,
      ),
    ).toBe("Corporate — tenant 12345678");
  });
  it("leaves an unambiguous one bare", () => {
    expect(
      spaceOptionLabel(
        { name: "Corporate", tenant_id: "12345678-aaaa" },
        new Map(),
        [twins[0]],
      ),
    ).toBe("Corporate");
  });
});

describe("IPSpacePicker", () => {
  it("tells two same-named spaces apart by tenant", async () => {
    render(
      <QueryClientProvider client={new QueryClient()}>
        <IPSpacePicker value="" onChange={() => {}} />
      </QueryClientProvider>,
    );
    expect(
      await screen.findByRole("option", { name: "Corporate — tenant: Acme" }),
    ).toBeTruthy();
    expect(screen.getByRole("option", { name: "Corporate" })).toBeTruthy();
  });
});
