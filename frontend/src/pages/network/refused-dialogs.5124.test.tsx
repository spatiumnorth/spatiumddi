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

// Swapped per test, so one dialog can be refused, retried and accepted.
const impl = vi.hoisted(() => ({
  createTrackedPrefix: null as null | (() => Promise<unknown>),
  bulkDelete: null as null | (() => Promise<unknown>),
}));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const pending = () => new Promise(() => {});
  const handlers: Record<string, unknown> = {
    "asnsApi.list": async () => ({ items: [ASN], total: 1 }),
    "asnsApi.listTrackedPrefixes": async () => [],
    "asnsApi.listHijacks": async () => [],
    "asnsApi.createTrackedPrefix": () => impl.createTrackedPrefix!(),
    "asnsApi.bulkDelete": () => impl.bulkDelete!(),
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

const never = () => new Promise<never>(() => {});

afterEach(() => {
  cleanup();
  impl.createTrackedPrefix = refuse("prefix already tracked for this ASN");
  impl.bulkDelete = refuse("gateway refused the bulk delete");
});
impl.createTrackedPrefix = refuse("prefix already tracked for this ASN");
impl.bulkDelete = refuse("gateway refused the bulk delete");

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

  it("Track a prefix: the refusal clears on retry and on reopen; success closes", async () => {
    wrap(<BgpMonitorTab asnId="a1" asnKind="public" />);
    const track = await screen.findByRole("button", { name: /Track prefix/ });
    await waitFor(() =>
      expect((track as HTMLButtonElement).disabled).toBe(false),
    );
    fireEvent.click(track);
    let dialog = await screen.findByRole("dialog");
    fireEvent.change(within(dialog).getByPlaceholderText("192.0.2.0/24"), {
      target: { value: "10.55.0.0/16" },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Add" }));
    await within(dialog).findByRole("alert");

    impl.createTrackedPrefix = never;
    fireEvent.click(within(dialog).getByRole("button", { name: "Add" }));
    await within(dialog).findByRole("button", { name: /Adding/ });
    expect(within(dialog).queryByRole("alert")).toBeNull();

    impl.createTrackedPrefix = refuse("prefix already tracked for this ASN");
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    fireEvent.click(track);
    dialog = await screen.findByRole("dialog");
    expect(within(dialog).queryByRole("alert")).toBeNull();
  });

  it("Track a prefix: a refusal that lands after Cancel is said on the tab", async () => {
    let reject: (e: unknown) => void = () => {};
    impl.createTrackedPrefix = () => new Promise((_r, j) => (reject = j));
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
    await within(dialog).findByRole("button", { name: /Adding/ });
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    reject(
      Object.assign(new Error("x"), {
        response: { status: 409, data: { detail: "prefix already tracked" } },
      }),
    );
    expect((await screen.findByRole("alert")).textContent).toMatch(
      /already tracked/,
    );
  });

  it("Track a prefix: an accepted Add closes the dialog", async () => {
    impl.createTrackedPrefix = async () => ({});
    wrap(<BgpMonitorTab asnId="a1" asnKind="public" />);
    const track = await screen.findByRole("button", { name: /Track prefix/ });
    await waitFor(() =>
      expect((track as HTMLButtonElement).disabled).toBe(false),
    );
    fireEvent.click(track);
    const dialog = await screen.findByRole("dialog");
    fireEvent.change(within(dialog).getByPlaceholderText("192.0.2.0/24"), {
      target: { value: "10.56.0.0/16" },
    });
    fireEvent.click(within(dialog).getByRole("button", { name: "Add" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("Delete ASNs: the refusal clears on retry and on reopen; success closes", async () => {
    wrap(<AsnsPage />);
    fireEvent.click(await screen.findByLabelText("Select AS4200000001"));
    fireEvent.click(await screen.findByRole("button", { name: /Delete 1/ }));
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: /Delete 1/ }));
    await within(dialog).findByRole("alert");

    let release: (v: unknown) => void = () => {};
    impl.bulkDelete = () => new Promise((r) => (release = r));
    fireEvent.click(within(dialog).getByRole("button", { name: /Delete 1/ }));
    await within(dialog).findByRole("button", { name: /Deleting/ });
    expect(within(dialog).queryByRole("alert")).toBeNull();
    release({ deleted: 0, not_found: [] });
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("Delete ASNs: a refusal is not carried into the next confirm", async () => {
    wrap(<AsnsPage />);
    fireEvent.click(await screen.findByLabelText("Select AS4200000001"));
    fireEvent.click(await screen.findByRole("button", { name: /Delete 1/ }));
    let dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: /Delete 1/ }));
    await within(dialog).findByRole("alert");
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    // Closed: the page says it instead.
    expect((await screen.findByRole("alert")).textContent).toMatch(
      /gateway refused/,
    );
    fireEvent.click(screen.getByRole("button", { name: /Delete 1/ }));
    dialog = await screen.findByRole("dialog");
    expect(within(dialog).queryByRole("alert")).toBeNull();
    expect(screen.queryByRole("alert")).toBeNull();
  });
});
