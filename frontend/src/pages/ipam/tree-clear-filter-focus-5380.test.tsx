/**
 * @vitest-environment jsdom
 *
 * The IPAM tree's "Clear the filter" under "Nothing in the tree matches"
 * removes the line it sits in. Focus goes to the filter box, not the page
 * body (#5380).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { IPSpace } from "@/lib/api";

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

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { IPAMPage } = await import("./IPAMPage");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
  sessionStorage.clear();
});

const space = {
  id: "sp-1",
  name: "lab-space",
  description: "",
  custom_fields: {},
  tags: {},
} as unknown as IPSpace;

describe("IPAM tree Clear the filter (#5380)", () => {
  it("hands focus to the filter box when the filter is cleared", async () => {
    answers.authApi = {
      myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
    };
    answers.ipamApi = {
      listSpaces: () => Promise.resolve([space]),
      listBlocks: () => Promise.resolve([]),
      listSubnets: () => Promise.resolve([]),
    };
    render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <MemoryRouter>
          <IPAMPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    const user = userEvent.setup();
    const box = await screen.findByLabelText(
      "Filter the IP space tree by CIDR or name",
      {},
      { timeout: 4000 },
    );
    await user.type(box, "zzzz");
    const clear = await screen.findByRole(
      "button",
      { name: "Clear the filter" },
      { timeout: 4000 },
    );
    clear.focus();
    await user.keyboard("{Enter}");
    await waitFor(() =>
      expect(
        screen.queryByRole("button", { name: "Clear the filter" }),
      ).toBeNull(),
    );
    expect((box as HTMLInputElement).value).toBe("");
    await waitFor(() => expect(document.activeElement).toBe(box));
  });
});
