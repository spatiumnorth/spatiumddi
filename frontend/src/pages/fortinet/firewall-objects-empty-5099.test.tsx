/**
 * @vitest-environment jsdom
 *
 * #5099 — a firewall's (or Meraki organization's) objects dialog, with
 * nothing mirrored yet, tells a reader to run a sync only when the reader
 * may: Sync Now, like each integration's sync route, takes a superadmin.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { ComponentType } from "react";

const who = vi.hoisted(() => ({ superadmin: false }));

const ROW = {
  id: "f1",
  name: "edge-1",
  description: "",
  enabled: true,
  host: "192.0.2.1",
  port: 443,
  org_id: "o1",
  ipam_space_id: "s1",
  dns_group_id: null,
  sync_interval_seconds: 300,
  last_synced_at: null,
  last_sync_error: null,
  tags: {},
};

vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return {
    ...actual,
    usePermissions: () => ({
      isSuperadmin: who.superadmin,
      can: () => who.superadmin,
      isLoading: false,
    }),
  };
});

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const pending = () => new Promise(() => {});
  const stubs = Object.fromEntries(
    Object.entries(actual)
      .filter(([name, v]) => name.endsWith("Api") && typeof v === "object")
      .map(([name]) => [
        name,
        new Proxy(
          {},
          {
            get: (_t, method) => {
              if (typeof method === "symbol") return undefined;
              if (
                ["fortinetApi", "merakiApi", "panosApi"].includes(name) &&
                method === "list"
              )
                return async () => [ROW];
              if (method === "listObjects") return async () => [];
              return pending;
            },
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ enabled: () => true, ready: true }),
}));

const { FortinetPage } = await import("./FortinetPage");
const { MerakiPage } = await import("../meraki/MerakiPage");
const { PanosPage } = await import("../panos/PanosPage");

afterEach(() => {
  cleanup();
  who.superadmin = false;
});

const PAGES: Array<[string, ComponentType, string, string]> = [
  ["FortiGate", FortinetPage, "View address objects", "address objects"],
  ["PAN-OS", PanosPage, "View address objects", "address objects"],
  ["Meraki", MerakiPage, "View policy objects", "policy objects"],
];

async function emptyLine(Page: ComponentType, button: string, su: boolean) {
  who.superadmin = su;
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter>
        <Page />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  fireEvent.click(await screen.findByTitle(button));
  return (await screen.findByText(/mirrored from this/)).textContent ?? "";
}

describe("objects dialog with nothing mirrored (#5099)", () => {
  for (const [label, Page, button, noun] of PAGES) {
    it(`${label}: a reader is not told to run a sync`, async () => {
      const text = await emptyLine(Page, button, false);
      expect(text).toContain(`No ${noun} mirrored from this`);
      expect(text).not.toMatch(/Run a sync first/);
      expect(text).toContain("A superadmin can run a sync.");
    });

    it(`${label}: a superadmin is`, async () => {
      const text = await emptyLine(Page, button, true);
      expect(text).toMatch(/Run a sync first\.$/);
    });
  }
});
