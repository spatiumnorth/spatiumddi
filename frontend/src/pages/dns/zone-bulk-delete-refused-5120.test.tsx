/**
 * @vitest-environment jsdom
 *
 * A refused bulk delete of a zone's records says why inside the open
 * "Delete N records" confirm, clears on retry and on reopen, and a success
 * still closes it (#5120, the class of #4744 / #5124).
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
import { MemoryRouter } from "react-router-dom";

const bulkDeleteRecords = vi.fn();
const pending = () => new Promise(() => {});

const rec = (id: string, name: string) => ({
  id,
  zone_id: "z1",
  view_id: null,
  name,
  fqdn: `${name}.ex.test.`,
  record_type: "A",
  value: "192.0.2.1",
  ttl: null,
  priority: null,
  weight: null,
  port: null,
  auto_generated: false,
  pool_member_id: null,
  tailscale_tenant_id: null,
});

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    dnsApi: new Proxy(
      {},
      {
        get: (_t, m) =>
          typeof m === "symbol"
            ? undefined
            : m === "bulkDeleteRecords"
              ? (...a: unknown[]) => bulkDeleteRecords(...a)
              : m === "listRecords"
                ? async () => ({
                    items: [rec("r1", "a"), rec("r2", "b")],
                    total: 2,
                    page: 1,
                    page_size: 100,
                  })
                : m === "listViews"
                  ? async () => []
                  : pending,
      },
    ),
  };
});

vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return {
    ...actual,
    usePermissions: () => ({
      can: () => true,
      isSuperadmin: true,
      isLoading: false,
    }),
  };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { ZoneDetailView } = await import("./DNSPage");

afterEach(() => {
  cleanup();
  bulkDeleteRecords.mockReset();
});

const refusal = () =>
  Object.assign(new Error("Request failed with status code 404"), {
    isAxiosError: true,
    response: { status: 404, data: { detail: "Zone not found" } },
  });

async function openConfirm() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <ZoneDetailView
          group={{ id: "g1", name: "grp" } as never}
          zone={
            {
              id: "z1",
              name: "ex.test.",
              zone_type: "primary",
              kind: "forward",
            } as never
          }
          onDeleted={() => {}}
        />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  await screen.findByText("a");
  const boxes = screen.getAllByRole("checkbox");
  // Header "select all" box is the first manual-record checkbox.
  fireEvent.click(boxes[0]);
  fireEvent.click(
    await screen.findByRole("button", { name: /Delete selected/ }),
  );
  await screen.findByText(/^Delete 2 records$/);
}

describe("zone records bulk delete refusal (#5120)", () => {
  it("says why inside the open confirm, clears on retry and on reopen", async () => {
    bulkDeleteRecords.mockRejectedValueOnce(refusal());
    await openConfirm();
    fireEvent.click(screen.getByRole("button", { name: "Move to Trash" }));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Zone not found");
    expect(screen.getByText(/^Delete 2 records$/)).toBeTruthy();

    // A retry drops the stale refusal while it runs.
    bulkDeleteRecords.mockImplementationOnce(pending);
    fireEvent.click(screen.getByRole("button", { name: "Move to Trash" }));
    await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
  });

  it("a reopened confirm starts without the last refusal", async () => {
    bulkDeleteRecords.mockRejectedValueOnce(refusal());
    await openConfirm();
    fireEvent.click(screen.getByRole("button", { name: "Move to Trash" }));
    await screen.findByRole("alert");
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    fireEvent.click(screen.getByRole("button", { name: /Delete selected/ }));
    await screen.findByText(/^Delete 2 records$/);
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("a success still closes the confirm", async () => {
    bulkDeleteRecords.mockResolvedValueOnce({ deleted: 2, skipped: [] });
    await openConfirm();
    fireEvent.click(screen.getByRole("button", { name: "Move to Trash" }));
    await waitFor(() =>
      expect(screen.queryByText(/^Delete 2 records$/)).toBeNull(),
    );
  });
});

describe("zone records bulk delete outcome bar (#5264)", () => {
  it("a skipped record is an alert, announced again on a repeat", async () => {
    bulkDeleteRecords.mockResolvedValueOnce({
      deleted: 1,
      skipped: [{ id: "r2", reason: "not found" }],
    });
    await openConfirm();
    fireEvent.click(screen.getByRole("button", { name: "Move to Trash" }));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("1 skipped");
    expect(alert.textContent).toContain("not found");

    // The next bulk delete clears the old bar while it runs.
    fireEvent.click(screen.getAllByRole("checkbox")[0]);
    fireEvent.click(
      await screen.findByRole("button", { name: /Delete selected/ }),
    );
    await screen.findByText(/^Delete 2 records$/);
    bulkDeleteRecords.mockImplementationOnce(pending);
    fireEvent.click(screen.getByRole("button", { name: "Move to Trash" }));
    await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
  });

  it("a provider that still serves the records is an alert, with its words", async () => {
    bulkDeleteRecords.mockResolvedValueOnce({
      deleted: 2,
      skipped: [],
      provider_warning: "Route 53 refused the change",
    });
    await openConfirm();
    fireEvent.click(screen.getByRole("button", { name: "Move to Trash" }));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("2 records moved to the trash");
    expect(alert.textContent).toContain(
      "The DNS provider has not removed them yet and will be retried: Route 53 refused the change",
    );
  });

  it("a clean single-batch delete draws no bar at all", async () => {
    bulkDeleteRecords.mockResolvedValueOnce({ deleted: 2, skipped: [] });
    await openConfirm();
    fireEvent.click(screen.getByRole("button", { name: "Move to Trash" }));
    await waitFor(() =>
      expect(screen.queryByText(/^Delete 2 records$/)).toBeNull(),
    );
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.queryByRole("status")).toBeNull();
  });
});
