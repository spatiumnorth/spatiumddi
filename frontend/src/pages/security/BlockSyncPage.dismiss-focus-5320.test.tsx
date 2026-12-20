/**
 * @vitest-environment jsdom
 *
 * The page notice's "Dismiss" removes the notice it sits in; focus goes to
 * a control in the page, not the body (#5320).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return { ...actual, usePermissions: () => ({ can: () => true }) };
});

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    blockSyncApi: {
      ...actual.blockSyncApi,
      listTargets: async () => [
        {
          target_kind: "unifi",
          target_id: "t1",
          name: "edge-1",
          block_sync_enabled: true,
          write_credentials_present: true,
        },
      ],
      listBlocks: async () => [],
      reconcile: async () => ({
        target_kind: "unifi",
        target_id: "t1",
        target_name: "edge-1",
        to_add: ["192.0.2.7"],
        to_remove: [],
        error: null,
      }),
    },
  };
});

const { BlockSyncPage } = await import("./BlockSyncPage");

afterEach(cleanup);

describe("Block sync page notice Dismiss (#5320)", () => {
  it("leaves focus inside the page when the notice goes", async () => {
    render(
      <main>
        <QueryClientProvider
          client={
            new QueryClient({ defaultOptions: { queries: { retry: false } } })
          }
        >
          <MemoryRouter>
            <BlockSyncPage />
          </MemoryRouter>
        </QueryClientProvider>
      </main>,
    );
    const user = userEvent.setup();
    await user.click(await screen.findByTitle("Preview + reconcile now"));
    await user.click(
      await screen.findByRole("button", { name: "Reconcile now" }),
    );
    await screen.findByText("Reconcile enqueued for edge-1.");
    const dismiss = screen.getByRole("button", { name: "Dismiss" });
    dismiss.focus();
    await user.keyboard("{Enter}");
    await waitFor(() =>
      expect(screen.queryByText("Reconcile enqueued for edge-1.")).toBeNull(),
    );
    await waitFor(() => expect(document.activeElement).not.toBe(document.body));
    expect(document.activeElement?.closest("main")).not.toBeNull();
    // The targets table right below the notice.
    expect(document.activeElement?.tagName).toBe("TABLE");
    expect(document.activeElement?.textContent).toContain("edge-1");
  });
});
