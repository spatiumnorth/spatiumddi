/**
 * @vitest-environment jsdom
 *
 * #7389 - on a Windows zone the Dynamic Updates box shows what the server has,
 * and only moving it writes the server's setting.
 */
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, describe, expect, it, vi } from "vitest";

const acl = {
  zone_id: "z1",
  version: "v1",
  dynamic_update_enabled: false,
  driver_names: ["windows_dns"],
  caps: { supported: true, supports_tsig_acl: true },
  entries: [],
  warnings: [],
  windows_servers: [{ server_name: "dc1", mode: "secure", error: null }],
};
const replace = vi.hoisted(() => vi.fn());

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    dnsApi: {
      ...actual.dnsApi,
      getZoneUpdateAcl: () => Promise.resolve(acl),
      listTSIGKeys: () => Promise.resolve([]),
      replaceZoneUpdateAcl: replace,
    },
  };
});

import { DynamicUpdateAclModal } from "./DynamicUpdateAclModal";

afterEach(() => {
  cleanup();
  replace.mockClear();
});

async function open() {
  replace.mockResolvedValue(acl);
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <DynamicUpdateAclModal
        groupId="g1"
        zoneId="z1"
        zoneName="corp.example.com."
        onClose={() => {}}
      />
    </QueryClientProvider>,
  );
  return (await screen.findByRole("checkbox")) as HTMLInputElement;
}

describe("Dynamic updates on a Windows zone", () => {
  it("shows Secure as on and saves nothing when left alone", async () => {
    const box = await open();
    expect(box.checked).toBe(true);
    expect(screen.getByText(/computers of the domain register/)).toBeTruthy();
    await userEvent.click(screen.getByRole("button", { name: "Save ACL" }));
    expect(replace).not.toHaveBeenCalled();
  });

  it("says what unticking does, and asks for it in those words", async () => {
    const box = await open();
    await userEvent.click(box);
    expect(screen.getByRole("alert").textContent).toMatch(
      /can no longer register/,
    );
    await userEvent.click(screen.getByRole("button", { name: "Save ACL" }));
    await waitFor(() =>
      expect(replace).toHaveBeenCalledWith("g1", "z1", {
        expected_version: "v1",
        dynamic_update_enabled: false,
        windows_updates: "refuse_all",
        entries: [],
      }),
    );
  });
});
