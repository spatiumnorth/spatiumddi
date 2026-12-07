/**
 * @vitest-environment jsdom
 *
 * A refused delete of an integration target is said inside its confirm
 * (#5210). Proxmox stands for the seven page-local Delete*Modal shells: the
 * refusal is drawn as role="alert" inside the still-open dialog, a retry
 * clears it while the request is in flight, a close + reopen starts clean,
 * and a delete the server accepts still closes the dialog.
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

const h = vi.hoisted(() => ({
  rows: [] as Record<string, unknown>[],
  del: vi.fn(),
}));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      myPermissions: async () => ({ is_superadmin: true, grants: [] }),
    },
    ipamApi: {
      ...actual.ipamApi,
      listSpaces: () => Promise.resolve([{ id: "sp1", name: "space one" }]),
    },
    dnsApi: { ...actual.dnsApi, listGroups: () => Promise.resolve([]) },
    proxmoxApi: {
      ...actual.proxmoxApi,
      listNodes: () => Promise.resolve(h.rows),
      deleteNode: (...a: unknown[]) => h.del(...a),
    },
  };
});

const { ProxmoxPage } = await import("./proxmox/ProxmoxPage");

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

const NODE = {
  id: "n1",
  name: "lab",
  description: "",
  enabled: false,
  ipam_space_id: "sp1",
  dns_group_id: null,
  sync_interval_seconds: 600,
  host: "192.0.2.61",
  port: 8006,
  verify_tls: true,
  token_id: "tok@pve!x",
  token_secret_present: true,
  last_sync_at: null,
  last_sync_error: null,
  mirror_vms: true,
  mirror_lxc: true,
  include_stopped: false,
  infer_vnet_subnets: false,
};

const refusal = () =>
  Promise.reject({
    response: { status: 404, data: { detail: "Proxmox endpoint not found" } },
  });

async function openConfirm() {
  fireEvent.click(await screen.findByRole("button", { name: "Delete" }));
  const dialog = await screen.findByRole("dialog", {
    name: "Delete Proxmox Endpoint",
  });
  fireEvent.click(within(dialog).getByRole("checkbox"));
  return dialog;
}

describe("a refused integration-target delete says why (#5210)", () => {
  it("shows the refusal in the open confirm, clears it on retry and on reopen", async () => {
    h.rows = [NODE];
    const qc = new QueryClient({
      defaultOptions: {
        queries: { retry: false },
        mutations: { retry: false },
      },
    });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <ProxmoxPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    // Refused: the confirm stays open and says why.
    h.del.mockImplementationOnce(refusal);
    let dialog = await openConfirm();
    fireEvent.click(within(dialog).getByRole("button", { name: "Delete" }));
    expect((await within(dialog).findByRole("alert")).textContent).toContain(
      "Proxmox endpoint not found",
    );
    expect(
      screen.getByRole("dialog", { name: "Delete Proxmox Endpoint" }),
    ).toBeTruthy();

    // Retry: the stale refusal goes while the new request is in flight.
    let settle!: () => void;
    h.del.mockImplementationOnce(
      () =>
        new Promise<void>((_, rej) => {
          settle = () =>
            rej({ response: { status: 409, data: { detail: "still armed" } } });
        }),
    );
    fireEvent.click(within(dialog).getByRole("button", { name: "Delete" }));
    await within(dialog).findByRole("button", { name: "Deleting…" });
    expect(within(dialog).queryByRole("alert")).toBeNull();
    settle();
    expect((await within(dialog).findByRole("alert")).textContent).toContain(
      "still armed",
    );

    // Cancel, then reopen: the new confirm starts clean.
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() =>
      expect(
        screen.queryByRole("dialog", { name: "Delete Proxmox Endpoint" }),
      ).toBeNull(),
    );
    dialog = await openConfirm();
    expect(within(dialog).queryByRole("alert")).toBeNull();

    // Accepted: the confirm closes.
    h.del.mockImplementationOnce(() => Promise.resolve());
    fireEvent.click(within(dialog).getByRole("button", { name: "Delete" }));
    await waitFor(() =>
      expect(
        screen.queryByRole("dialog", { name: "Delete Proxmox Endpoint" }),
      ).toBeNull(),
    );
    expect(h.del).toHaveBeenCalledTimes(3);
  });
});
