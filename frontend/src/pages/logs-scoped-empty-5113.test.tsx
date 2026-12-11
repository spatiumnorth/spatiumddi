/**
 * @vitest-environment jsdom
 *
 * Logs empty agent tab under a server-scoped grant (#5113): "none you may
 * read" must not be drawn as "none exist".
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";

let perms = {
  can: (_a: string, _r: string) => false,
  hasAnyGrantFor: (_a: string, _r: string) => false,
};
vi.mock("@/hooks/usePermissions", () => ({ usePermissions: () => perms }));

import { EmptyAgentTab } from "./LogsPage";

afterEach(cleanup);

describe("EmptyAgentTab", () => {
  it("says the grant covers none for a server-scoped user", () => {
    perms = { can: () => false, hasAnyGrantFor: () => true };
    render(<EmptyAgentTab kind="DHCP" drivers="kea" />);
    expect(screen.getByText(/does not cover any DHCP server/)).toBeTruthy();
    expect(screen.queryByText(/Register a DHCP server/)).toBeNull();
  });

  it("keeps the register hint for a full reader", () => {
    perms = { can: () => true, hasAnyGrantFor: () => true };
    render(<EmptyAgentTab kind="DHCP" drivers="kea" />);
    expect(screen.getByText(/Register a DHCP server/)).toBeTruthy();
  });
});
