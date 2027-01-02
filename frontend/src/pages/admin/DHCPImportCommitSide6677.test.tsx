/**
 * @vitest-environment jsdom
 *
 * #6677: choosing Overwrite says what changes on the scope and what stays.
 * #6672: a class the group already has is not shown as one to be created.
 */
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type {
  DHCPImportConflictAction,
  DHCPImportPreview,
  DHCPImportScopeConflict,
} from "@/lib/api";
import { PreviewPanel } from "./DHCPImportPage";

const CIDR = "10.0.0.0/24";

const conflict: DHCPImportScopeConflict = {
  subnet_cidr: CIDR,
  existing_scope_id: "s1",
  existing_subnet_id: "n1",
  existing_subnet_name: "lab",
  existing_pool_count: 0,
  existing_reservation_count: 14,
  soft_deleted: false,
  action: "skip",
  overwrite_changes: ["Lease time: 3600 becomes 7200."],
  overwrite_settings_kept: ["Relay agents stay: 198.51.100.1."],
};

const preview: DHCPImportPreview = {
  source: "kea",
  scopes: [
    {
      subnet_cidr: CIDR,
      address_family: "ipv4",
      name: "",
      description: "",
      lease_time: 3600,
      min_lease_time: null,
      max_lease_time: null,
      is_active: true,
      options: {},
      pools: [],
      reservations: [],
      ddns_enabled: false,
      ddns_hostname_policy: "",
      v6_address_mode: "",
      skipped_options: {},
      ha_info: null,
      parse_warnings: [],
    },
  ],
  client_classes: (["different", "same", null] as const).map((existing, i) => ({
    name: `class-${i}`,
    match_expression: "",
    description: "",
    options: {},
    supported: true,
    warning: null,
    existing,
  })),
  conflicts: [conflict],
  warnings: [],
  unsupported: [],
  total_pools: 0,
  total_reservations: 0,
  address_family_histogram: {},
};

function show(action: DHCPImportConflictAction) {
  render(
    <PreviewPanel
      preview={preview}
      decisions={{ [CIDR]: { action } }}
      setDecisions={vi.fn()}
      conflictByCidr={new Map([[CIDR, conflict]])}
      canCreateSubnets={false}
      onCommit={vi.fn()}
      committing={false}
      onReset={vi.fn()}
    />,
  );
}

afterEach(cleanup);

describe("DHCP import preview (#6677, #6672)", () => {
  it("lists what Overwrite changes and keeps", () => {
    show("overwrite");
    const said = screen.getByRole("list").textContent ?? "";
    expect(said).toContain("Overwrite changes: Lease time: 3600 becomes 7200.");
    expect(said).toContain("Relay agents stay: 198.51.100.1.");
  });

  it("marks the classes the group already has", () => {
    show("skip");
    expect(screen.getByText(/class-0/).textContent).toContain(
      "exists with another rule, which is kept",
    );
    expect(screen.getByText(/class-1/).textContent).toContain("exists already");
    expect(screen.getByText(/class-2/).textContent).toBe("class-2");
  });
});
