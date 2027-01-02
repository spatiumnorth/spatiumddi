/**
 * @vitest-environment jsdom
 *
 * A date typed without its time is not saved as "no date" (#6918).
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

const bulk = vi.hoisted(() => vi.fn());

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    ipamApi: { ...actual.ipamApi, bulkEditAddresses: bulk },
    customFieldsApi: { list: () => Promise.resolve([]) },
    authApi: {
      myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
    },
  };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { BulkEditAddressesModal } = await import("./IPAMPage");

afterEach(cleanup);

describe("Bulk edit with a half typed date (#6918)", () => {
  it("says so and sends nothing", async () => {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <BulkEditAddressesModal
            ipIds={["a1", "a2"]}
            onClose={() => {}}
            onDone={() => {}}
          />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    fireEvent.click(screen.getByRole("checkbox", { name: /Reserved until/i }));
    // jsdom never sets badInput; a browser does for a day without a time.
    Object.defineProperty(
      screen.getByLabelText("New reserved until"),
      "validity",
      { value: { badInput: true } },
    );
    fireEvent.click(screen.getByRole("button", { name: "Apply to all" }));
    await waitFor(() =>
      expect(document.body.textContent).toContain(
        "is not a complete date and time",
      ),
    );
    expect(bulk).not.toHaveBeenCalled();
  });
});
