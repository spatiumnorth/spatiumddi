/**
 * @vitest-environment jsdom
 *
 * A refused press inside an open dialog says why inside that dialog (#5124):
 * Track a prefix's Add and Delete ASNs drew the reason on the page behind it.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const ASN = {
  id: "a1",
  number: 4200000001,
  name: "lab",
  description: "",
  kind: "private",
  holder_org: null,
  registry: "private",
  whois_state: "n/a",
  whois_last_checked_at: "2026-10-23T00:00:00Z",
  tags: {},
  custom_fields: {},
};

const refuse = (detail: string) => async () => {
  throw Object.assign(new Error(detail), {
    response: { status: 409, data: { detail } },
  });
};

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const pending = () => new Promise(() => {});
  const handlers: Record<string, unknown> = {
    "asnsApi.list": async () => ({ items: [ASN], total: 1 }),
    "asnsApi.listTrackedPrefixes": async () => [],
    "asnsApi.listHijacks": async () => [],
    "asnsApi.createTrackedPrefix": refuse(
      "prefix already tracked for this ASN",
    ),
    "asnsApi.bulkDelete": refuse("gateway refused the bulk delete"),
    "authApi.myPermissions": async () => ({ is_superadmin: true, grants: [] }),
  };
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
                : (handlers[`${name}.${String(method)}`] ?? pending),
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

const { AsnsPage } = await import("./AsnsPage");
const { BgpMonitorTab } = await import("./BgpMonitorTab");

afterEach(cleanup);

function wrap(ui: React.ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("refused presses inside dialogs (#5124)", () => {
  it("Track a prefix: the refusal is an alert inside the dialog", async () => {
    wrap(<BgpMonitorTab asnId="a1" asnKind="public" />);
    const track = await screen.findByRole("button", { name: /Track prefix/ });
    await waitFor(() =>
      expect((track as HTMLButtonElement).disabled).toBe(false),
    );
    fireEvent.click(track);
    const dialog = await screen.findByRole("dialog");
    fireEvent.change(within(dialog).getByPlaceholderText("192.0.2.0/24"), {
      target: { value: "10.55.0.0/16" },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Add" }));
    const alert = await within(dialog).findByRole("alert");
    expect(alert.textContent).toMatch(/already tracked/);
  });

  it("Delete ASNs: the refusal is an alert inside the confirm", async () => {
    wrap(<AsnsPage />);
    fireEvent.click(await screen.findByLabelText("Select AS4200000001"));
    fireEvent.click(await screen.findByRole("button", { name: /Delete 1/ }));
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: /Delete 1/ }));
    const alert = await within(dialog).findByRole("alert");
    expect(alert.textContent).toMatch(/gateway refused/);
  });
});
