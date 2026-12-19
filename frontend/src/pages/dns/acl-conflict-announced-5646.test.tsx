/**
 * @vitest-environment jsdom
 *
 * #5646: the 409 "Someone changed this ACL" notice is announced when the save
 * is refused: an alert inserted by the refusal, holding the Reload button.
 */
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, describe, expect, it, vi } from "vitest";

const getAcl = vi.fn();
const replaceAcl = vi.fn();

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    dnsApi: {
      ...actual.dnsApi,
      getZoneUpdateAcl: (...a: unknown[]) => getAcl(...a),
      replaceZoneUpdateAcl: (...a: unknown[]) => replaceAcl(...a),
      listTSIGKeys: () => Promise.resolve([]),
    },
  };
});

import { DynamicUpdateAclModal } from "./DynamicUpdateAclModal";

const caps = {
  supports_ip_acl: true,
  supports_tsig_acl: true,
  supports_name_scoping: false,
  supports_per_type: false,
  coarse_enum_only: false,
  supported: true,
};
const acl = (version: string, cidr: string) => ({
  zone_id: "z1",
  version,
  dynamic_update_enabled: true,
  driver_names: ["bind9"],
  caps,
  entries: [
    {
      id: "e1",
      seq: 0,
      action: "grant",
      match_kind: "ip",
      ip_cidr: cidr,
      tsig_key_id: null,
      tsig_key_name: null,
      name_scope: null,
      name_pattern: null,
      record_types: null,
    },
  ],
  warnings: [],
});

function mount() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <DynamicUpdateAclModal
        groupId="g1"
        zoneId="z1"
        zoneName="a.example.com."
        onClose={() => {}}
      />
    </QueryClientProvider>,
  );
}

// Replace the single entry's CIDR, so the save has a change to send.
async function setCidr(cidr: string) {
  const input = screen.getByDisplayValue(/^10\.\d+\.\d+\.\d+\/32$/);
  await userEvent.clear(input);
  await userEvent.type(input, cidr);
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("ACL version conflict is announced (#5646)", () => {
  it("the 409 notice is an alert that appears with the refusal", async () => {
    getAcl.mockResolvedValue(acl("v1", "10.0.0.1/32"));
    replaceAcl.mockRejectedValueOnce({
      response: {
        status: 409,
        data: { detail: { code: "ACL_VERSION_CONFLICT", message: "x" } },
      },
    });
    mount();
    const save = await screen.findByRole("button", { name: "Save ACL" });
    await setCidr("10.0.0.2/32");
    expect(screen.queryByText(/Someone changed this ACL/)).toBeNull();
    await userEvent.click(save);
    const alerts = await screen.findAllByRole("alert");
    const notice = alerts.find((n) =>
      /Someone changed this ACL since you opened it/.test(n.textContent ?? ""),
    );
    expect(notice).toBeTruthy();
    expect(notice?.querySelector("button")?.textContent).toBe("Reload");
  });
});
