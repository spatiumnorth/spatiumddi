/**
 * @vitest-environment jsdom
 *
 * A read-only user is not offered New provider (the routes are
 * superadmin-only) and is not told "No providers configured" over a refused
 * list read (#2525).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  within,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const state: { superadmin: boolean; refused: boolean; hasKey: boolean | null } =
  {
    superadmin: false,
    refused: true,
    hasKey: null,
  };
const updateProvider = vi.fn().mockResolvedValue({});
const createProvider = vi.fn().mockResolvedValue({});
const testUnsaved = vi.fn().mockResolvedValue({
  ok: true,
  detail: "Reached",
  latency_ms: 1,
  sample_models: [],
});
const deleteProvider = vi.fn();
const provider = (hasKey: boolean) => ({
  id: "p1",
  name: "local",
  kind: "openai_compat",
  base_url: "http://192.0.2.1:11434/v1",
  has_api_key: hasKey,
  default_model: "m",
  is_enabled: false,
  priority: 100,
  options: {},
  system_prompt_override: null,
  enabled_tools: null,
  is_on_prem: false,
  created_at: "2026-10-23T00:00:00Z",
  modified_at: "2026-10-23T00:00:00Z",
});

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      myPermissions: async () => ({
        is_superadmin: state.superadmin,
        grants: state.superadmin
          ? []
          : [{ action: "read", resource_type: "*", resource_id: null }],
      }),
    },
    aiApi: {
      ...actual.aiApi,
      listProviders: async () =>
        state.refused
          ? Promise.reject({
              response: {
                status: 403,
                data: { detail: "Superadmin required" },
              },
            })
          : state.hasKey === null
            ? []
            : [provider(state.hasKey)],
      updateProvider: (id: string, body: unknown) => updateProvider(id, body),
      createProvider: (body: unknown) => createProvider(body),
      testUnsaved: (body: unknown) => testUnsaved(body),
      deleteProvider: (id: string) => deleteProvider(id),
      getDefaultSystemPrompt: async () => "",
    },
  };
});

import { AIProvidersPage } from "./AIProvidersPage";

function renderPage() {
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter>
        <AIProvidersPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}
afterEach(() => {
  cleanup();
  state.hasKey = null;
});

describe("AI Providers for a Viewer (#2525)", () => {
  it("says the list may not be seen, never that there are none", async () => {
    state.superadmin = false;
    state.refused = true;
    renderPage();
    await screen.findByText(/don't have permission to see AI providers/);
    expect(document.body.textContent).not.toContain("No providers configured");
  });

  it("disables New provider with its reason", async () => {
    state.superadmin = false;
    state.refused = true;
    renderPage();
    const btn = screen.getByRole("button", {
      name: /New provider/,
    }) as HTMLButtonElement;
    await vi.waitFor(() => expect(btn.disabled).toBe(true));
    expect(btn.title).toBe("Requires superadmin");
  });

  it("offers a superadmin New provider, and the empty text on a real empty list", async () => {
    state.superadmin = true;
    state.refused = false;
    renderPage();
    await screen.findByText(/No providers configured/);
    const btn = screen.getByRole("button", {
      name: /New provider/,
    }) as HTMLButtonElement;
    await vi.waitFor(() => expect(btn.disabled).toBe(false));
  });
});

const priorityInput = () => screen.getByDisplayValue("100") as HTMLInputElement;

describe("Edit AI provider saves only what changed (#4236)", () => {
  async function open() {
    state.superadmin = true;
    state.refused = false;
    state.hasKey = true;
    updateProvider.mockClear();
    renderPage();
    fireEvent.click(await screen.findByLabelText("Edit provider"));
    await screen.findByText(/API key/);
  }

  it("sends only the changed field", async () => {
    await open();
    fireEvent.change(priorityInput(), { target: { value: "50" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(updateProvider).toHaveBeenCalledTimes(1));
    expect(updateProvider.mock.calls[0][1]).toEqual({ priority: 50 });
  });

  it("a Save with nothing changed sends nothing", async () => {
    await open();
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(screen.queryByRole("button", { name: "Save" })).toBeNull(),
    );
    expect(updateProvider).not.toHaveBeenCalled();
  });
});

describe("Edit AI provider's API key (#2622)", () => {
  async function openEdit(hasKey: boolean) {
    state.superadmin = true;
    state.refused = false;
    state.hasKey = hasKey;
    updateProvider.mockClear();
    renderPage();
    fireEvent.click(await screen.findByLabelText("Edit provider"));
    await screen.findByText(/API key/);
  }

  it("offers a Remove control that sends api_key '' and keeps the key otherwise", async () => {
    await openEdit(true);
    const text = document.body.textContent ?? "";
    expect(text).not.toMatch(/clear to remove/i);
    expect(text).toMatch(/a key is stored/);
    // Saved with another field changed: the key is not sent, so it is kept.
    fireEvent.change(priorityInput(), { target: { value: "50" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(updateProvider).toHaveBeenCalledTimes(1));
    expect(updateProvider.mock.calls[0][1]).not.toHaveProperty("api_key");
    cleanup();
    await openEdit(true);
    const key = screen.getByLabelText(/^API key/) as HTMLInputElement;
    fireEvent.click(screen.getByLabelText("Remove the stored key"));
    // Greyed while the key is to be removed, usable again once unticked.
    expect(key.disabled).toBe(true);
    fireEvent.click(screen.getByLabelText("Remove the stored key"));
    expect(key.disabled).toBe(false);
    fireEvent.click(screen.getByLabelText("Remove the stored key"));
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(updateProvider).toHaveBeenCalledTimes(1));
    expect(updateProvider.mock.calls[0][1].api_key).toBe("");
  });

  it("says nothing is stored, and offers no Remove, for a provider with no key", async () => {
    await openEdit(false);
    expect(document.body.textContent).toMatch(/no key stored/);
    expect(screen.queryByLabelText("Remove the stored key")).toBeNull();
  });
});

describe("New AI provider's API key (#6694)", () => {
  async function openNew() {
    state.superadmin = true;
    state.refused = false;
    createProvider.mockClear();
    testUnsaved.mockClear();
    renderPage();
    const btn = screen.getByRole("button", {
      name: /New provider/,
    }) as HTMLButtonElement;
    await vi.waitFor(() => expect(btn.disabled).toBe(false));
    fireEvent.click(btn);
    fireEvent.change(screen.getByLabelText("Name"), {
      target: { value: "hosted" },
    });
  }
  const keyInput = () => screen.getByLabelText(/^API key/) as HTMLInputElement;
  const type = (value: string) =>
    fireEvent.change(keyInput(), { target: { value } });
  const press = (name: string) =>
    fireEvent.click(screen.getByRole("button", { name }));

  it("takes a typed key, for every kind, and sends it to Test and Create", async () => {
    await openNew();
    const kind = screen.getByLabelText("Kind") as HTMLSelectElement;
    for (const { value } of Array.from(kind.options)) {
      fireEvent.change(kind, { target: { value } });
      expect(keyInput().disabled).toBe(false);
    }
    type("made-up-key");
    press("Test connection");
    await waitFor(() => expect(testUnsaved).toHaveBeenCalledTimes(1));
    expect(testUnsaved.mock.calls[0][0].api_key).toBe("made-up-key");
    press("Create");
    await waitFor(() => expect(createProvider).toHaveBeenCalledTimes(1));
    expect(createProvider.mock.calls[0][0].api_key).toBe("made-up-key");
  });

  it.each([
    ["nothing was typed", []],
    ["the key was typed and cleared", ["made-up-key", ""]],
  ])("sends no key when %s", async (_label, typed) => {
    await openNew();
    for (const value of typed) type(value);
    expect(keyInput().disabled).toBe(false);
    press("Create");
    await waitFor(() => expect(createProvider).toHaveBeenCalledTimes(1));
    expect(createProvider.mock.calls[0][0].api_key).toBeNull();
  });
});

const confirmButton = () =>
  within(screen.getByRole("dialog")).getByRole("button", {
    name: "Delete provider",
  });

describe("A refused Delete provider says why (#5407)", () => {
  it("says a 404 was not found, and the list read again drops the row", async () => {
    state.superadmin = true;
    state.refused = false;
    state.hasKey = false;
    deleteProvider.mockReset();
    deleteProvider.mockImplementation(async () => {
      // Another administrator deleted it first: the list no longer has it.
      state.hasKey = null;
      throw { response: { status: 404, data: { detail: "not found" } } };
    });
    renderPage();
    fireEvent.click(await screen.findByLabelText("Delete provider"));
    fireEvent.click(confirmButton());
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBe(
      "Couldn't delete local: it was not found, and may have been deleted",
    );
    expect(deleteProvider).toHaveBeenCalledWith("p1");
    await waitFor(() =>
      expect(screen.queryByLabelText("Delete provider")).toBeNull(),
    );
  });

  it("gives the server's reason for any other refusal, and a retry that works clears it", async () => {
    state.superadmin = true;
    state.refused = false;
    state.hasKey = false;
    deleteProvider.mockReset();
    deleteProvider.mockRejectedValueOnce({
      response: { status: 403, data: { detail: "Superadmin required" } },
    });
    deleteProvider.mockResolvedValueOnce(undefined);
    renderPage();
    fireEvent.click(await screen.findByLabelText("Delete provider"));
    fireEvent.click(confirmButton());
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBe(
      "Couldn't delete local: Superadmin required",
    );
    // The dialog stays open on the refusal: its button is the retry.
    fireEvent.click(confirmButton());
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(deleteProvider).toHaveBeenCalledTimes(2);
  });
});
