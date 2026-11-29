/**
 * @vitest-environment jsdom
 *
 * Features page — the Integrations tab lists integrations alphabetically, as
 * the sidebar does, while the Features tab keeps the catalog's order (#5076).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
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

function mod(id: string, label: string, group: string): FeatureModuleEntry {
  return {
    id,
    label,
    group,
    description: `${label} description`,
    default_enabled: true,
    enabled: true,
    requires: [],
  };
}

// Catalog order, deliberately not alphabetical in either group.
const CATALOG: FeatureModuleEntry[] = [
  mod("reports.top_n", "Top-N reports", "Compliance"),
  mod("reports.audit", "Audit PDF", "Compliance"),
  mod("integrations.tailscale", "Tailscale", "Integrations"),
  mod("integrations.cloud", "Cloud", "Integrations"),
  mod("integrations.paloalto", "Palo Alto", "Integrations"),
  mod("integrations.docker", "docker", "Integrations"),
];

function order(labels: string[]): string[] {
  const text = document.body.textContent ?? "";
  return labels
    .filter((l) => text.includes(`${l} description`))
    .sort(
      (a, b) =>
        text.indexOf(`${a} description`) - text.indexOf(`${b} description`),
    );
}

async function renderPage() {
  list.mockResolvedValue(CATALOG);
  const { FeaturesPage } = await import("./FeaturesPage");
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  render(
    <QueryClientProvider client={qc}>
      <FeaturesPage />
    </QueryClientProvider>,
  );
  await screen.findByText("Top-N reports description");
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  // The page keeps its tab in session storage; start each test on Features.
  sessionStorage.clear();
});

describe("Integrations tab order (#5076)", () => {
  it("lists integrations alphabetically, ignoring case", async () => {
    await renderPage();
    fireEvent.click(screen.getByRole("button", { name: "Integrations" }));
    await screen.findByText("Cloud description");
    expect(order(["Tailscale", "Cloud", "Palo Alto", "docker"])).toEqual([
      "Cloud",
      "docker",
      "Palo Alto",
      "Tailscale",
    ]);
  });

  it("leaves the Features tab in the catalog's order", async () => {
    await renderPage();
    expect(order(["Top-N reports", "Audit PDF"])).toEqual([
      "Top-N reports",
      "Audit PDF",
    ]);
  });
});
