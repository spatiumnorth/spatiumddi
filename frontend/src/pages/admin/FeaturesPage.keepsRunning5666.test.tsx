/**
 * @vitest-environment jsdom
 *
 * The Turn off confirmation names what still runs for the features whose
 * jobs, endpoints or alerts are exempt from the module gate (#5666), and
 * stops promising their records stay untouched.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { FeatureModuleEntry } from "@/lib/api";

const list = vi.fn();

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    featureModulesApi: {
      list: () => list(),
      toggle: vi.fn(),
      approvalsLock: () =>
        Promise.resolve({ approvals_protect_controls: false }),
    },
  };
});

vi.mock("@/hooks/usePermissions", async () => ({
  ...(await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  )),
  usePermissions: () => ({ can: () => true, isSuperadmin: true }),
}));

function mod(id: string, label: string): FeatureModuleEntry {
  return {
    id,
    label,
    group: "Network",
    description: `${label} description`,
    default_enabled: true,
    enabled: true,
    requires: [],
  };
}

const CATALOG = [
  mod("network.device", "Network devices"),
  mod("security.certificates", "Certificates"),
  mod("reports.top_n", "Top-N reports"),
];

async function open(label: string) {
  list.mockResolvedValue(CATALOG);
  const { FeaturesPage } = await import("./FeaturesPage");
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <FeaturesPage />
    </QueryClientProvider>,
  );
  await screen.findByText(`${label} description`);
  fireEvent.click(screen.getByLabelText(`Disable ${label}`));
  return await screen.findByRole("dialog");
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  sessionStorage.clear();
});

describe("Turn off dialog, what keeps running (#5666)", () => {
  it("retention feature: names the pruning, drops 'untouched'", async () => {
    const d = await open("Network devices");
    expect(within(d).getByText(/What keeps running anyway/)).toBeTruthy();
    expect(
      within(d).getByText(/Old ARP entries are still deleted/),
    ).toBeTruthy();
    expect(d.textContent).not.toMatch(/untouched/);
    expect(d.textContent).not.toMatch(/exactly as it was/);
  });

  it("certificates: names renewal and its alert, keeps the data promise", async () => {
    const d = await open("Certificates");
    expect(within(d).getByText(/auto-renewal keeps running/)).toBeTruthy();
    expect(d.textContent).toMatch(/untouched/);
  });

  it("an ordinary feature gets the generic text only", async () => {
    const d = await open("Top-N reports");
    expect(within(d).queryByText(/What keeps running anyway/)).toBeNull();
    expect(d.textContent).toMatch(/untouched/);
  });
});
