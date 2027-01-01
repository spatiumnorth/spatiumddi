/**
 * @vitest-environment jsdom
 *
 * #6197: importing from a live Windows server says the scopes arrive disabled,
 * offers to enable them, and the result marks the ones left disabled.
 */
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { DHCPImportCommitResult, DHCPImportPreview } from "@/lib/api";
import { CommitResultPanel, PreviewPanel } from "./DHCPImportPage";

const CIDR = "10.250.5.0/24";

const preview: DHCPImportPreview = {
  source: "windows_dhcp",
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
  conflicts: [],
  warnings: [],
  unsupported: [],
  total_pools: 0,
  total_reservations: 0,
  address_family_histogram: { ipv4: 1 },
};

afterEach(cleanup);

describe("DHCP import, enabling scopes (#6197)", () => {
  it("offers to enable them, unticked, and says why", () => {
    const setEnableScopes = vi.fn();
    render(
      <PreviewPanel
        preview={preview}
        decisions={{}}
        setDecisions={vi.fn()}
        conflictByCidr={new Map()}
        canCreateSubnets
        onCommit={vi.fn()}
        committing={false}
        onReset={vi.fn()}
        enableScopes={false}
        setEnableScopes={setEnableScopes}
      />,
    );
    const box = screen.getByRole("checkbox", {
      name: "Enable the imported scopes on commit",
    }) as HTMLInputElement;
    expect(box.checked).toBe(false);
    expect(screen.getByText(/they are imported disabled/)).toBeTruthy();
    fireEvent.click(box);
    expect(setEnableScopes).toHaveBeenCalledWith(true);
  });

  it("offers no choice when the target group holds the Windows server", () => {
    render(
      <PreviewPanel
        preview={{ ...preview, keeps_source_state: true }}
        decisions={{}}
        setDecisions={vi.fn()}
        conflictByCidr={new Map()}
        canCreateSubnets
        onCommit={vi.fn()}
        committing={false}
        onReset={vi.fn()}
        enableScopes={false}
        setEnableScopes={vi.fn()}
      />,
    );
    expect(screen.queryByRole("checkbox")).toBeNull();
    expect(
      screen.getByText(/enabled or disabled as Windows has it/),
    ).toBeTruthy();
  });

  it("marks a scope that was left disabled", () => {
    const result: DHCPImportCommitResult = {
      target_group_id: "g1",
      scopes: [
        {
          subnet_cidr: CIDR,
          action_taken: "created",
          scope_id: "s1",
          subnet_id: "n1",
          subnet_created: false,
          pools_created: 1,
          reservations_created: 0,
          error: null,
          is_active: false,
        },
      ],
      client_classes_created: 0,
      warnings: [],
      total_scopes_created: 1,
      total_scopes_overwrote: 0,
      total_scopes_skipped: 0,
      total_scopes_failed: 0,
      total_subnets_created: 0,
      total_pools_created: 1,
      total_reservations_created: 0,
    };
    render(<CommitResultPanel result={result} onReset={vi.fn()} />);
    expect(screen.getByText("disabled")).toBeTruthy();
  });
});
