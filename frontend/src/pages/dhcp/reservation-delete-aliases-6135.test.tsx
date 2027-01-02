/**
 * @vitest-environment jsdom
 *
 * #6135: the reservation delete confirm names the DNS aliases that go to the
 * Trash with it, and counts the ones the caller may not read.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const previewDeleteStatic = vi.fn();
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    dhcpApi: {
      ...actual.dhcpApi,
      listScopesByGroup: () =>
        Promise.resolve([
          { id: "sc1", name: "lan", subnet_id: "sn1", address_family: "ipv4" },
        ]),
      listStatics: () =>
        Promise.resolve([
          {
            id: "st1",
            scope_id: "sc1",
            mac_address: "02:00:00:00:00:01",
            ip_address: "10.0.0.5",
            hostname: "h1",
            description: "",
            client_id: null,
          },
        ]),
      listPools: () => Promise.resolve([]),
      previewDeleteStatic: (...args: unknown[]) => previewDeleteStatic(...args),
    },
  };
});
vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return { ...actual, usePermissions: () => ({ can: () => true }) };
});

const { ServerPoolsOrStaticsTab } = await import("./DHCPPage");
afterEach(() => {
  cleanup();
  previewDeleteStatic.mockReset();
});

async function openConfirm() {
  const user = userEvent.setup();
  render(
    <QueryClientProvider client={new QueryClient()}>
      <ServerPoolsOrStaticsTab groupId="g1" kind="statics" />
    </QueryClientProvider>,
  );
  await user.click(
    await screen.findByRole("button", {
      name: "Delete static assignment 10.0.0.5",
    }),
  );
}

describe("reservation delete confirm (#6135)", () => {
  it("names the aliases and counts the hidden ones", async () => {
    previewDeleteStatic.mockResolvedValue({
      alias_count: 3,
      aliases: [
        { fqdn: "www.corp.example.", record_type: "CNAME", value: "h1." },
      ],
    });
    await openConfirm();
    expect(await screen.findByText("www.corp.example CNAME")).toBeTruthy();
    expect(
      screen.getByText("2 DNS aliases you do not have permission to view"),
    ).toBeTruthy();
    expect(previewDeleteStatic).toHaveBeenCalledWith("st1");
  });

  it("says when the aliases could not be read", async () => {
    previewDeleteStatic.mockRejectedValue(new Error("boom"));
    await openConfirm();
    expect(
      await screen.findByText(
        "They could not be read. Any the address has go to the Trash.",
        {},
        { timeout: 5000 },
      ),
    ).toBeTruthy();
  });
});
