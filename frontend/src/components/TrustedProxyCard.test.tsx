/**
 * @vitest-environment jsdom
 *
 * The trusted reverse proxy card (#6129): the broad-range refusal offers its
 * own tick, the tick does not outlive the list that earned it, and an install
 * that is not an appliance shows the reason and no editor.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

import type { TrustedProxy } from "@/lib/api";
import { TrustedProxyCard } from "./TrustedProxyCard";

const get = vi.fn();
const set = vi.fn();

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    applianceApi: {
      getTrustedProxy: () => get(),
      setTrustedProxy: (b: unknown) => set(b),
    },
  };
});

const base: TrustedProxy = {
  supported: true,
  unsupported_reason: null,
  cidrs: [],
  max_entries: 32,
  caller_ip: "192.0.2.5",
  node_subnets: [{ node: "n1", network: "192.0.2.0/24" }],
  broad_warnings: [],
  blocked_by_web_ui: [],
};

const refusal = {
  response: {
    status: 422,
    data: { detail: "… pass acknowledge_broad=true to trust it anyway." },
  },
};

function show() {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  render(
    <QueryClientProvider client={client}>
      <TrustedProxyCard />
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  get.mockResolvedValue(base);
  set.mockReset();
});
afterEach(cleanup);

async function openEditor(value: string) {
  show();
  fireEvent.click(await screen.findByRole("button", { name: "Edit…" }));
  fireEvent.change(screen.getByLabelText("Proxy addresses"), {
    target: { value },
  });
}

describe("TrustedProxyCard", () => {
  it("saves one entry per line or comma", async () => {
    set.mockResolvedValue({ ...base, cidrs: ["192.0.2.5/32"] });
    await openEditor("192.0.2.5,\n2001:db8::5");
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(set).toHaveBeenCalledWith({
        cidrs: ["192.0.2.5", "2001:db8::5"],
        acknowledge_broad: false,
      }),
    );
    expect(await screen.findByText("192.0.2.5/32")).toBeTruthy();
  });

  it("asks for a tick on a broad range and drops it when the list changes", async () => {
    set.mockRejectedValue(refusal);
    await openEditor("0.0.0.0/0");
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    const tick = await screen.findByRole("checkbox");
    const save = screen.getByRole<HTMLButtonElement>("button", {
      name: "Save",
    });
    expect(save.disabled).toBe(true);
    fireEvent.click(tick);
    expect(save.disabled).toBe(false);
    fireEvent.change(screen.getByLabelText("Proxy addresses"), {
      target: { value: "::/0" },
    });
    await waitFor(() => expect(screen.queryByRole("checkbox")).toBeNull());
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(set).toHaveBeenLastCalledWith({
        cidrs: ["::/0"],
        acknowledge_broad: false,
      }),
    );
  });

  it("shows the reason and no editor where it is not supported", async () => {
    get.mockResolvedValue({
      ...base,
      supported: false,
      unsupported_reason: "Not an appliance.",
    });
    show();
    expect(await screen.findByText("Not an appliance.")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Edit…" })).toBeNull();
  });
});
