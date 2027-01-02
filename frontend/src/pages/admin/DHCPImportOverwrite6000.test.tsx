/**
 * @vitest-environment jsdom
 *
 * #6000: choosing Overwrite says which reservation addresses it deletes, keeps
 * and frees, and the result names the ones it kept.
 */
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type {
  DHCPImportCommitResult,
  DHCPImportConflictAction,
  DHCPImportPreview,
  DHCPImportScopeConflict,
} from "@/lib/api";
import { CommitResultPanel, PreviewPanel } from "./DHCPImportPage";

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
  overwrite_removes: Array.from({ length: 12 }, (_, i) => `10.0.0.${i + 1}`),
  overwrite_keeps: ["10.0.0.20"],
  overwrite_frees: ["10.0.0.30"],
  overwrite_returns: ["10.0.0.40"],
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
  client_classes: [],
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

describe("DHCP import Overwrite of a live scope (#6000)", () => {
  it("says what it deletes, keeps and frees", () => {
    show("overwrite");
    const said = screen.getByRole("list").textContent ?? "";
    expect(said).toMatch(/deletes 12 reservation IP addresses/);
    expect(said).toContain("10.0.0.10 and 2 more");
    expect(said).not.toContain("10.0.0.11");
    expect(said).toMatch(/keeps 1 IP address with DNS aliases/);
    expect(said).toContain("10.0.0.20");
    expect(said).toMatch(/frees 1 IP address with an E911/);
    expect(said).toContain("10.0.0.30");
    expect(said).toMatch(/gives back 1 IP address that a reservation/);
    expect(said).toContain("10.0.0.40");
  });

  it("says nothing of it while Skip is chosen", () => {
    show("skip");
    expect(screen.queryByRole("list")).toBeNull();
  });

  it("names the kept and freed addresses in the result", () => {
    const result: DHCPImportCommitResult = {
      target_group_id: "g1",
      scopes: [
        {
          subnet_cidr: CIDR,
          action_taken: "overwrote",
          scope_id: "s2",
          subnet_id: "n1",
          subnet_created: false,
          pools_created: 0,
          reservations_created: 0,
          error: null,
          addresses_kept: ["10.0.0.20"],
          addresses_freed: ["10.0.0.30"],
          addresses_returned: ["10.0.0.40"],
        },
      ],
      client_classes_created: 0,
      warnings: [],
      total_scopes_created: 0,
      total_scopes_overwrote: 1,
      total_scopes_skipped: 0,
      total_scopes_failed: 0,
      total_subnets_created: 0,
      total_pools_created: 0,
      total_reservations_created: 0,
    };
    render(<CommitResultPanel result={result} onReset={vi.fn()} />);
    expect(screen.getByText(/Kept 1 IP address/).textContent).toContain(
      "10.0.0.20",
    );
    expect(screen.getByText(/E911 binding deactivated/).textContent).toContain(
      "10.0.0.30",
    );
    expect(screen.getByText(/Gave back 1 IP address/).textContent).toContain(
      "10.0.0.40",
    );
  });
});
