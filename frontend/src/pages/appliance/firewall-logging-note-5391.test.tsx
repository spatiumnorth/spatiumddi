/**
 * @vitest-environment jsdom
 *
 * #5391 — the Firewall logs section's "logging on, enforcement off" note
 * points at the enforcement switch, which takes admin on the appliance
 * (useApplianceAdminGate). A reader without it is told who may, not told
 * to turn it on.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { ReactNode } from "react";

const who = vi.hoisted(() => ({ admin: false }));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    applianceApprovalApi: {
      ...actual.applianceApprovalApi,
      list: () => Promise.resolve([]),
    },
    firewallApi: {
      ...actual.firewallApi,
      getEnforcement: () =>
        Promise.resolve({ enabled: false, logging_enabled: true }),
    },
  };
});

vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return {
    ...actual,
    usePermissions: () => ({
      can: (action: string, type: string) =>
        who.admin && action === "admin" && type === "appliance",
      isSuperadmin: false,
      isLoading: false,
    }),
  };
});

const { FirewallLogsSection } = await import("./FirewallTab");

function wrap(node: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={qc}>{node}</QueryClientProvider>);
}

afterEach(() => {
  cleanup();
  who.admin = false;
});

describe("Firewall logging note (#5391)", () => {
  it("names who may turn on enforcement to a reader without appliance admin", async () => {
    wrap(<FirewallLogsSection />);
    const note = await screen.findByText(/firewall enforcement is off/);
    expect(note.textContent).toContain(
      "A user with admin permission on the appliance can turn on enforcement from the Policies section.",
    );
    expect(note.textContent).not.toMatch(/log yet\. Turn on enforcement/);
  });

  it("keeps the instruction for an appliance admin", async () => {
    who.admin = true;
    wrap(<FirewallLogsSection />);
    const note = await screen.findByText(/firewall enforcement is off/);
    expect(note.textContent).toContain(
      "log yet. Turn on enforcement from the Policies section.",
    );
  });
});
