/**
 * @vitest-environment jsdom
 *
 * The Wake result line in the IP detail dialog is announced (#5213): alert on
 * failure, status on success, and a repeat failure re-announces because the
 * old line is cleared first.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { IPAddress } from "@/lib/api";

type Answer = (...args: unknown[]) => unknown;
const answers: Record<string, Record<string, Answer>> = {};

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
            get: (_t, method) =>
              typeof method === "symbol"
                ? undefined
                : (...args: unknown[]) =>
                    (answers[name]?.[method] ?? pending)(...args),
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

let nmapModuleOn = true;
vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({
    modules: [],
    ready: true,
    isLoading: false,
    isError: false,
    refetch: () => {},
    enabled: (id: string) => (id === "tools.nmap" ? nmapModuleOn : true),
  }),
}));

const { IPDetailModal } = await import("./IPDetailModal");

afterEach(() => {
  cleanup();
  nmapModuleOn = true;
  for (const name of Object.keys(answers)) delete answers[name];
});

function signInAs(grants: [string, string, string?][]) {
  const myPermissions = vi.fn(() =>
    Promise.resolve({
      is_superadmin: false,
      grants: grants.map(([action, resource_type, resource_id]) => ({
        action,
        resource_type,
        resource_id: resource_id ?? null,
      })),
    }),
  );
  answers.authApi = { myPermissions };
  return myPermissions;
}

const STAMP = "2026-10-22T00:00:00Z";
const ADDR = {
  id: "a1",
  subnet_id: "s1",
  address: "10.71.1.10",
  status: "allocated",
  role: null,
  hostname: "h",
  fqdn: null,
  description: "",
  mac_address: "aa:bb:cc:dd:ee:ff",
  tags: {},
  custom_fields: {},
  last_profile_scan_id: null,
  last_profiled_at: STAMP,
  created_at: STAMP,
  modified_at: STAMP,
} as unknown as IPAddress;

function openDetail() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <IPDetailModal
          address={ADDR}
          canEdit={true}
          onClose={() => {}}
          onEdit={() => {}}
          onScan={() => {}}
        />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const wakeButton = () =>
  Array.from(document.querySelectorAll("button")).find(
    (b) => b.textContent?.trim() === "Wake",
  ) as HTMLButtonElement;

async function opened() {
  openDetail();
  await waitFor(() => expect(wakeButton()).toBeTruthy());
  await new Promise((r) => setTimeout(r, 50));
}

const GRANTS: [string, string][] = [
  ["read", "use_network_tools"],
  ["write", "subnet"],
];

describe("Wake result line is announced (#5213)", () => {
  it("is an alert on failure, cleared before a repeat, and a status on success", async () => {
    signInAs(GRANTS);
    let fail = true;
    answers.ipamApi = {
      wakeAddress: () =>
        fail
          ? Promise.reject(new Error("no route"))
          : Promise.resolve({ mac: "aa:bb", ran_from: "server" }),
    };
    await opened();
    fireEvent.click(wakeButton());
    await waitFor(() =>
      expect(document.querySelector('[role="alert"]')?.textContent).toContain(
        "no route",
      ),
    );
    expect(document.querySelector('[role="status"]')).toBeNull();
    // Repeat: the old line goes away while the request is in flight.
    answers.ipamApi.wakeAddress = () => new Promise(() => {});
    fireEvent.click(wakeButton());
    expect(document.querySelector('[role="alert"]')).toBeNull();
    // Success announces politely.
    fail = false;
    answers.ipamApi.wakeAddress = () =>
      Promise.resolve({ mac: "aa:bb", ran_from: "server" });
    cleanup();
    await opened();
    fireEvent.click(wakeButton());
    await waitFor(() =>
      expect(document.querySelector('[role="status"]')?.textContent).toContain(
        "Magic packet sent to aa:bb",
      ),
    );
    expect(document.querySelector('[role="alert"]')).toBeNull();
  });
});
