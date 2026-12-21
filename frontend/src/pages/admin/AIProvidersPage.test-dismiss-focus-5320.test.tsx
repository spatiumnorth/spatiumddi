/**
 * @vitest-environment jsdom
 *
 * A provider's Test connection result: its "dismiss" removes the result it
 * sits in; focus goes to a control in the page, not the body (#5320).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      myPermissions: async () => ({ is_superadmin: true, grants: [] }),
    },
    aiApi: {
      ...actual.aiApi,
      listProviders: async () => [
        {
          id: "p1",
          name: "local",
          kind: "openai_compat",
          base_url: "http://192.0.2.1:11434/v1",
          has_api_key: false,
          default_model: "m",
          is_enabled: true,
          priority: 100,
          options: {},
          system_prompt_override: null,
          enabled_tools: null,
          created_at: "2026-10-23T00:00:00Z",
          modified_at: "2026-10-23T00:00:00Z",
        },
      ],
      testProvider: async () => ({
        ok: true,
        detail: "Reached the provider",
        latency_ms: 12,
        sample_models: [],
      }),
      getDefaultSystemPrompt: async () => "",
    },
  };
});

import { AIProvidersPage } from "./AIProvidersPage";

afterEach(cleanup);

describe("AI provider test result dismiss (#5320)", () => {
  it("leaves focus inside the page when the result goes", async () => {
    render(
      <main>
        <QueryClientProvider
          client={
            new QueryClient({ defaultOptions: { queries: { retry: false } } })
          }
        >
          <MemoryRouter>
            <AIProvidersPage />
          </MemoryRouter>
        </QueryClientProvider>
      </main>,
    );
    const user = userEvent.setup();
    await user.click(await screen.findByLabelText("Test connection"));
    await screen.findByText("Reached the provider");
    const dismiss = screen.getByRole("button", { name: "dismiss" });
    dismiss.focus();
    await user.keyboard("{Enter}");
    await waitFor(() =>
      expect(screen.queryByText("Reached the provider")).toBeNull(),
    );
    await waitFor(() => expect(document.activeElement).not.toBe(document.body));
    expect(document.activeElement?.closest("main")).not.toBeNull();
  });
});
