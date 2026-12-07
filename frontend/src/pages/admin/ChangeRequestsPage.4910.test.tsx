/**
 * @vitest-environment jsdom
 *
 * The approval-policy dialog offers only what the server gates (#4910) and
 * refuses a TTL the server would refuse instead of saving 168 (#4911).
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

const h = vi.hoisted(() => ({ create: vi.fn(), failGateable: false }));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: { ...actual.authApi, me: async () => ({ id: "me" }) },
    changeRequestsApi: {
      ...actual.changeRequestsApi,
      list: async () => [],
      listPolicies: async () => [],
      gateablePairs: async () => {
        if (h.failGateable) throw new Error("boom");
        return [
          { action: "admin", resource_type: "manage_block_sync" },
          { action: "delete", resource_type: "subnet" },
        ];
      },
      createPolicy: (...a: unknown[]) => {
        h.create(...a);
        return Promise.resolve({});
      },
    },
    featureModulesApi: {
      ...actual.featureModulesApi,
      getApprovalsLock: async () => ({ approvals_protect_controls: false }),
    },
  };
});
vi.mock("@/hooks/usePermissions", () => ({
  usePermissions: () => ({ can: () => true, isSuperadmin: true }),
}));

const { ChangeRequestsPage } = await import("./ChangeRequestsPage");

afterEach(() => {
  h.failGateable = false;
  cleanup();
  vi.clearAllMocks();
});

async function openNew(
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } }),
) {
  render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <ChangeRequestsPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  fireEvent.click(await screen.findByText("policies", {}, { timeout: 10000 }));
  fireEvent.click(
    await screen.findByRole(
      "button",
      { name: /New policy/ },
      { timeout: 10000 },
    ),
  );
  await screen.findByText("New approval policy", {}, { timeout: 10000 });
}

describe("Approval policy dialog", { timeout: 30000 }, () => {
  it("offers only the actions the server gates", async () => {
    await openNew();
    await waitFor(
      () => {
        const opts = Array.from(
          (screen.getByLabelText("Action") as HTMLSelectElement).options,
        ).map((o) => o.value);
        expect(opts).toEqual(["admin", "delete"]);
      },
      { timeout: 10000 },
    );
  });

  it("says so and holds Save when the actions cannot be read (#5228)", async () => {
    h.failGateable = true;
    await openNew();
    const alert = await screen.findByRole("alert", {}, { timeout: 10000 });
    expect(alert.textContent).toMatch(/Couldn't load|couldn't load/i);
    expect(
      (screen.getByRole("button", { name: "Save" }) as HTMLButtonElement)
        .disabled,
    ).toBe(true);
  });

  it("keeps an answer already held when a refetch fails (#5228)", async () => {
    h.failGateable = true;
    const client = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    client.setQueryData(
      ["change-requests", "policies", "gateable"],
      [
        { action: "admin", resource_type: "manage_block_sync" },
        { action: "delete", resource_type: "subnet" },
      ],
    );
    await openNew(client);
    await waitFor(
      () =>
        expect(
          client.getQueryState(["change-requests", "policies", "gateable"])
            ?.status,
        ).toBe("error"),
      { timeout: 10000 },
    );
    const opts = Array.from(
      (screen.getByLabelText("Action") as HTMLSelectElement).options,
    ).map((o) => o.value);
    expect(opts).toEqual(["admin", "delete"]);
    expect(screen.queryByText(/couldn't load/i)).toBeNull();
    expect(
      (screen.getByRole("button", { name: "Save" }) as HTMLButtonElement)
        .disabled,
    ).toBe(false);
  });

  it("refuses a TTL of 0 or blank without saving 168", async () => {
    await openNew();
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "x" } });
    fireEvent.change(screen.getByLabelText("Resource type"), {
      target: { value: "subnet" },
    });
    for (const v of ["0", ""]) {
      fireEvent.change(screen.getByLabelText("TTL (hours)"), {
        target: { value: v },
      });
      fireEvent.click(screen.getByRole("button", { name: "Save" }));
      expect(
        await screen.findByText(/TTL must be a whole number/),
      ).toBeTruthy();
    }
    expect(h.create).not.toHaveBeenCalled();
    fireEvent.change(screen.getByLabelText("TTL (hours)"), {
      target: { value: "24" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(h.create).toHaveBeenCalled());
    expect(h.create.mock.calls[0][0].ttl_hours).toBe(24);
  });
});
