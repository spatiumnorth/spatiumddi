/**
 * @vitest-environment jsdom
 *
 * The toggle error's "Dismiss" removes the alert it sits in; focus goes to
 * a control in the page, not the body (#5320).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    featureModulesApi: {
      list: () =>
        Promise.resolve([
          {
            id: "reports.top_n",
            label: "Top-N reports",
            group: "Compliance",
            description: "Top-N description",
            default_enabled: true,
            enabled: false,
            requires: [],
          },
        ]),
      toggle: () =>
        Promise.reject({
          response: { status: 422, data: { detail: "Refused for a reason." } },
        }),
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

afterEach(cleanup);

describe("Features toggle error Dismiss (#5320)", () => {
  it("leaves focus inside the page when the alert goes", async () => {
    const { FeaturesPage } = await import("./FeaturesPage");
    render(
      <main>
        <QueryClientProvider
          client={
            new QueryClient({ defaultOptions: { queries: { retry: false } } })
          }
        >
          <FeaturesPage />
        </QueryClientProvider>
      </main>,
    );
    const user = userEvent.setup();
    await user.click(await screen.findByLabelText("Enable Top-N reports"));
    await screen.findByText(/Refused for a reason/);
    const dismiss = screen.getByRole("button", { name: "Dismiss" });
    dismiss.focus();
    await user.keyboard("{Enter}");
    await waitFor(() => expect(screen.queryByText(/Refused for/)).toBeNull());
    expect(document.activeElement).not.toBe(document.body);
    expect(document.activeElement?.closest("main")).not.toBeNull();
  });
});
