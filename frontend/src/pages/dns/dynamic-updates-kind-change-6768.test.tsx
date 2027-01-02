/**
 * @vitest-environment jsdom
 *
 * #6768 - the Dynamic Updates dialog saves what it shows: an entry turned to a
 * source address keeps nothing only a key can have, and a scope that takes no
 * name keeps no name.
 */
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, describe, expect, it, vi } from "vitest";

const acl = {
  zone_id: "z1",
  version: "v1",
  dynamic_update_enabled: true,
  driver_names: ["bind9"],
  caps: {
    supported: true,
    supports_tsig_acl: true,
    supports_ip_acl: true,
    supports_name_scoping: true,
    supports_per_type: true,
  },
  entries: [],
  warnings: [],
};
const replace = vi.hoisted(() => vi.fn());

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    dnsApi: {
      ...actual.dnsApi,
      getZoneUpdateAcl: () => Promise.resolve(acl),
      listTSIGKeys: () =>
        Promise.resolve([{ id: "k1", name: "ddns", algorithm: "hmac-sha256" }]),
      replaceZoneUpdateAcl: replace,
    },
  };
});

import { DynamicUpdateAclModal } from "./DynamicUpdateAclModal";

afterEach(() => {
  cleanup();
  replace.mockClear();
});

async function openWithKeyEntry() {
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
  const user = userEvent.setup();
  await user.click(await screen.findByRole("button", { name: "Add entry" }));
  await screen.findByRole("option", { name: "ddns (hmac-sha256)" });
  await user.selectOptions(select("— pick a TSIG key —"), "k1");
  return user;
}

function select(optionName: string) {
  return screen
    .getByRole("option", { name: optionName })
    .closest("select") as HTMLSelectElement;
}

const save = () => screen.getByRole("button", { name: "Save ACL" });

describe("Dynamic updates, an entry that changes its kind", () => {
  it("drops deny, scope, name and types when it becomes an address", async () => {
    const user = await openWithKeyEntry();
    await user.selectOptions(select("deny"), "deny");
    await user.selectOptions(select("subdomain of…"), "subdomain");
    await user.type(
      screen.getByPlaceholderText("wks.example.com."),
      "wks.corp.example.com.",
    );
    await user.type(screen.getByPlaceholderText("types (A, PTR…)"), "A");
    await user.selectOptions(select("Source IP/CIDR"), "ip");
    await user.type(
      screen.getByPlaceholderText("10.0.0.0/24 or 10.0.0.5"),
      "192.0.2.0/24",
    );

    expect((save() as HTMLButtonElement).disabled).toBe(false);
    await user.click(save());
    await waitFor(() => expect(replace).toHaveBeenCalled());
    expect(replace.mock.calls[0][2].entries).toEqual([
      {
        match_kind: "ip",
        action: "grant",
        ip_cidr: "192.0.2.0/24",
        tsig_key_id: null,
        name_scope: null,
        name_pattern: null,
        record_types: null,
      },
    ]);
  });

  it("drops the name when the scope no longer takes one", async () => {
    const user = await openWithKeyEntry();
    await user.selectOptions(select("subdomain of…"), "subdomain");
    await user.type(
      screen.getByPlaceholderText("wks.example.com."),
      "wks.corp.example.com.",
    );
    await user.selectOptions(select("any name"), "");
    await user.click(save());
    await waitFor(() => expect(replace).toHaveBeenCalled());
    expect(replace.mock.calls[0][2].entries[0]).toMatchObject({
      name_scope: null,
      name_pattern: null,
    });
  });
});
