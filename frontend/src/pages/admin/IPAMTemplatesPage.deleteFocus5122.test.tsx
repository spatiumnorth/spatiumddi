/**
 * @vitest-environment jsdom
 *
 * #5122: a row's Delete that asks with the browser's confirm() removes its
 * own button when the list is read again; focus must land on the next
 * row's Delete, never the page body.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const tpl = (id: string, name: string) => ({
  id,
  name,
  description: "",
  applies_to: "subnet",
});
let rows = [tpl("t1", "first"), tpl("t2", "second")];

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    ipamApi: {
      ...actual.ipamApi,
      listTemplates: vi.fn(async () => rows),
      deleteTemplate: vi.fn(async (id: string) => {
        rows = rows.filter((r) => r.id !== id);
      }),
    },
  };
});
vi.mock("@/hooks/usePermissions", () => ({
  usePermissions: () => ({ can: () => true }),
  permissionGate: () => ({}),
  disabledBecause: () => undefined,
}));
vi.mock("@/hooks/useModuleOn", () => ({
  useModuleOn: () => true,
}));

const { IPAMTemplatesPage } = await import("./IPAMTemplatesPage");

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  rows = [tpl("t1", "first"), tpl("t2", "second")];
});

describe("IPAM template Delete after a browser confirm (#5122)", () => {
  it("hands focus to the next row's Delete once the row goes", async () => {
    vi.spyOn(window, "confirm").mockReturnValue(true);
    render(
      <QueryClientProvider client={new QueryClient()}>
        <MemoryRouter>
          <main>
            <IPAMTemplatesPage />
          </main>
        </MemoryRouter>
      </QueryClientProvider>,
    );
    const first = await screen.findByLabelText("Delete template first");
    first.focus();
    await userEvent.keyboard("{Enter}");
    await waitFor(() => expect(first.isConnected).toBe(false));
    await waitFor(() => {
      expect(document.activeElement).not.toBe(document.body);
      expect(document.activeElement?.getAttribute("aria-label")).toBe(
        "Delete template second",
      );
    });
  });
});
