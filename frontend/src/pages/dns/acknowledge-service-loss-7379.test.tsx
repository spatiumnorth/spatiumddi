/**
 * @vitest-environment jsdom
 *
 * #7379 / #7378: a refused Save that can be acknowledged asks in its own
 * confirm, and confirming sends the same Save with the acknowledgement.
 */
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

const updateServer = vi.fn();
const createView = vi.fn();

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
    },
    dnsApi: {
      ...actual.dnsApi,
      updateServer: (...a: unknown[]) => updateServer(...a),
      createView: (...a: unknown[]) => createView(...a),
      listViews: () => Promise.resolve([]),
      listServers: () => Promise.resolve([server]),
      listGroups: () => Promise.resolve([]),
      forwarderPresets: () => Promise.resolve({ presets: [] }),
      blocklistCoverage: () => Promise.resolve(undefined),
    },
  };
});

const { ServerModal, ViewModal } = await import("./DNSPage");

const refused = (code: string, message: string) => ({
  response: { status: 409, data: { detail: { code, message } } },
});

const server = {
  id: "s1",
  group_id: "g1",
  name: "ns1",
  driver: "bind9",
  host: "192.0.2.1",
  port: 53,
  api_port: null,
  roles: [],
  notes: "",
  is_enabled: true,
  is_primary: true,
  has_credentials: false,
};

const wrap = (ui: React.ReactElement) => {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
};

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("acknowledging a refused save", () => {
  it("asks before the group's only server is disabled (#7379)", async () => {
    updateServer
      .mockRejectedValueOnce(
        refused("group_left_without_server", "ns1 is the only working server."),
      )
      .mockResolvedValue(server);
    const onClose = vi.fn();
    const user = userEvent.setup();
    wrap(
      <ServerModal groupId="g1" server={server as never} onClose={onClose} />,
    );

    await user.click(await screen.findByRole("checkbox", { name: /Enabled/ }));
    await user.click(screen.getByRole("button", { name: /^Save/ }));
    await screen.findByText("ns1 is the only working server.");
    expect(onClose).not.toHaveBeenCalled();
    expect(updateServer.mock.calls[0][2]).not.toHaveProperty(
      "acknowledge_service_loss",
    );

    await user.click(screen.getByRole("button", { name: "Save anyway" }));
    await vi.waitFor(() => expect(onClose).toHaveBeenCalled());
    expect(updateServer.mock.calls[1][2]).toMatchObject({
      is_enabled: false,
      acknowledge_service_loss: true,
    });
  });

  it("asks before a view leaves clients refused (#7378)", async () => {
    createView
      .mockRejectedValueOnce(
        refused("view_clients_refused", "Other clients are refused."),
      )
      .mockResolvedValue({ id: "v1" });
    const onClose = vi.fn();
    const user = userEvent.setup();
    wrap(<ViewModal groupId="g1" view={null} onClose={onClose} />);

    await user.type(await screen.findByPlaceholderText("guest"), "lan");
    await user.click(screen.getByRole("button", { name: "Create" }));
    await screen.findByText("Other clients are refused.");

    await user.click(screen.getByRole("button", { name: "Save anyway" }));
    await vi.waitFor(() => expect(onClose).toHaveBeenCalled());
    expect(createView.mock.calls[1][1]).toMatchObject({
      name: "lan",
      acknowledge_refused_clients: true,
    });
  });
});
