/**
 * @vitest-environment jsdom
 *
 * The commit's outcome ("Created N IPs.") is announced to a screen reader
 * through a status live region (#5379).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { Subnet } from "@/lib/api";

vi.mock("@/lib/api", () => ({
  formatApiError: (e: unknown) => String(e),
  ipamApi: {
    getEffectiveSubnetDns: () => Promise.resolve({ dns_group_ids: [] }),
    bulkAllocateCommit: () =>
      Promise.resolve({
        created: 5,
        summary: [],
        sample_created: ["10.0.5.1"],
      }),
    bulkAllocatePreview: () =>
      Promise.resolve({
        total: 10,
        will_create: 5,
        conflicts_in_use: 0,
        conflicts_in_pool: 0,
        conflicts_fqdn: 0,
        conflicts_no_perm: 0,
        sample: [],
        warnings: [],
      }),
  },
  dnsApi: { listZones: () => Promise.resolve([]) },
}));
vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({
    modules: [],
    ready: true,
    isLoading: false,
    isError: false,
    refetch: () => {},
    enabled: () => true,
  }),
}));

const { BulkAllocateModal } = await import("./BulkAllocateModal");

afterEach(cleanup);

describe("Bulk allocate commit outcome (#5379)", () => {
  it("is announced as a status", async () => {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <BulkAllocateModal
          subnet={{ id: "s", network: "10.0.5.0/24", name: "x" } as Subnet}
          onClose={() => {}}
        />
      </QueryClientProvider>,
    );
    const template = screen.getByText("Hostname template", {
      selector: "label",
    }).nextElementSibling as HTMLInputElement;
    fireEvent.change(template, { target: { value: "h-{n}" } });
    await waitFor(() =>
      expect(
        (screen.getByRole("button", { name: /Preview/ }) as HTMLButtonElement)
          .disabled,
      ).toBe(false),
    );
    fireEvent.click(screen.getByRole("button", { name: /Preview/ }));
    fireEvent.click(
      await screen.findByRole("button", { name: /Allocate 5 IP/ }),
    );
    const created = await screen.findByText("Created 5 IPs.");
    expect(created.closest('[role="status"]')).toBeTruthy();
  });
});
