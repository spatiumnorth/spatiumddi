/**
 * @vitest-environment jsdom
 *
 * The subscription dialog says the event types could not be read, not
 * "0 of 0 selected", and does not let Create save an everything-subscription
 * the operator never chose (#5654).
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

const failing = vi.hoisted(() => ({ on: true }));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      myPermissions: async () => ({ is_superadmin: true, grants: [] }),
    },
    webhooksApi: {
      ...actual.webhooksApi,
      list: async () => [],
      listEventTypes: async () => {
        if (failing.on) throw new Error("Network Error");
        return ["ip_address.created", "zone.updated"];
      },
      listDeliveries: () => new Promise(() => {}),
    },
  };
});

const { WebhooksPage } = await import("./WebhooksPage");

afterEach(() => {
  cleanup();
  failing.on = true;
});

async function openNew() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <WebhooksPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  const btn = (await screen.findByRole("button", {
    name: /New subscription/,
  })) as HTMLButtonElement;
  await waitFor(() => expect(btn.disabled).toBe(false));
  fireEvent.click(btn);
  return screen.findByRole("dialog");
}

describe("webhook dialog event types (#5654)", () => {
  it("says the read failed and holds Create", async () => {
    const dialog = await openNew();
    expect(
      await screen.findByText(/Couldn't load the event types/),
    ).toBeTruthy();
    expect(dialog.textContent).not.toMatch(/0 of 0 selected/);
    fireEvent.change(screen.getByPlaceholderText(/ops-automation/), {
      target: { value: "x" },
    });
    fireEvent.change(screen.getByPlaceholderText(/automation.example.com/), {
      target: { value: "https://192.0.2.1/h" },
    });
    const create = screen.getByRole("button", { name: "Create" });
    expect((create as HTMLButtonElement).disabled).toBe(true);
  });

  it("enables Create once the list is read", async () => {
    failing.on = false;
    await openNew();
    await screen.findByText(/0 of 2 selected/);
    fireEvent.change(screen.getByPlaceholderText(/ops-automation/), {
      target: { value: "x" },
    });
    fireEvent.change(screen.getByPlaceholderText(/automation.example.com/), {
      target: { value: "https://192.0.2.1/h" },
    });
    const create = screen.getByRole("button", { name: "Create" });
    expect((create as HTMLButtonElement).disabled).toBe(false);
  });

  it("keeps the count when the list was read", async () => {
    failing.on = false;
    const dialog = await openNew();
    expect(await screen.findByText(/0 of 2 selected/)).toBeTruthy();
    expect(dialog.textContent).not.toMatch(/Couldn't load/);
  });
});
