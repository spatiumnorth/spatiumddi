/**
 * @vitest-environment jsdom
 *
 * #6577: New Phone Profile showed the curated vendors' names and never their
 * descriptions, which say which phones and firmware each entry covers.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    ipamApi: { ...actual.ipamApi, listSubnets: () => Promise.resolve([]) },
    dhcpApi: {
      ...actual.dhcpApi,
      listPhoneProfiles: () => Promise.resolve([]),
      listScopesByGroup: () => Promise.resolve([]),
      listVendorPresets: () => Promise.resolve([]),
      listVoipVendors: () =>
        Promise.resolve([
          {
            vendor: "Mitel",
            match_hint: "ipphone.mitel.com",
            description: "SIP firmware phones need the vendor Aastra.",
            options: [],
          },
        ]),
    },
  };
});
vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return {
    ...actual,
    usePermissions: () => ({ can: () => true, isSuperadmin: true }),
  };
});

const { PhoneProfilesTab } = await import("./PhoneProfilesTab");
afterEach(cleanup);

describe("New Phone Profile (#6577)", () => {
  it("shows the picked vendor's description, and only while it is picked", async () => {
    render(
      <QueryClientProvider client={new QueryClient()}>
        <PhoneProfilesTab groupId="g1" />
      </QueryClientProvider>,
    );
    await userEvent.click(
      screen.getByRole("button", { name: /New Phone Profile/ }),
    );
    const vendors = (
      await screen.findByRole("option", { name: "Mitel" })
    ).closest("select")!;
    expect(screen.queryByText(/need the vendor Aastra/)).toBeNull();
    fireEvent.change(vendors, { target: { value: "Mitel" } });
    expect(screen.getByText(/need the vendor Aastra/)).toBeTruthy();
    fireEvent.change(vendors, { target: { value: "" } });
    expect(screen.queryByText(/need the vendor Aastra/)).toBeNull();
  });
});
