/**
 * @vitest-environment jsdom
 *
 * Windows DHCP: the edit dialog shows the stored WinRM settings and an
 * untouched save keeps them (it sends no windows_credentials block).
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
import type { DHCPServer } from "@/lib/api";

const createServer = vi.fn();
const updateServer = vi.fn();
// Edit reads the server fresh on open (#3739).
let stored: unknown;
vi.mock("@/lib/api", () => ({
  formatApiError: (e: unknown) => String(e),
  dhcpApi: {
    listGroups: () => Promise.resolve([]),
    getServer: () => Promise.resolve(stored),
    createServer: (...a: unknown[]) => createServer(...a),
    updateServer: (...a: unknown[]) => updateServer(...a),
  },
}));

const { CreateServerModal } = await import("./CreateServerModal");

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

const STORED = {
  id: "s1",
  name: "win-dhcp1",
  description: "",
  driver: "windows_dhcp",
  host: "dhcp1.corp.example",
  port: 67,
  server_group_id: null,
  ha_peer_url: "",
  has_credentials: true,
  winrm_settings: {
    winrm_port: 5986,
    transport: "credssp",
    use_tls: true,
    verify_tls: true,
  },
} as unknown as DHCPServer;

function ui(server?: DHCPServer) {
  stored = server;
  render(
    <QueryClientProvider client={new QueryClient()}>
      <CreateServerModal server={server} onClose={() => {}} />
    </QueryClientProvider>,
  );
}
const control = <T extends HTMLElement>(label: string) =>
  screen.getByLabelText(label) as T;
const ready = () => screen.findByLabelText("WinRM Port");
const port = () => control<HTMLInputElement>("WinRM Port");
const transport = () => control<HTMLSelectElement>("Auth Transport");
const useTls = () => control<HTMLInputElement>("Use HTTPS (port 5986)");
const verifyTls = () => control<HTMLInputElement>("Verify TLS certificate");

describe("Windows DHCP WinRM settings round-trip", () => {
  it("the edit dialog shows the stored settings", async () => {
    ui(STORED);
    await ready();
    expect(port().value).toBe("5986");
    expect(transport().value).toBe("credssp");
    expect(useTls().checked).toBe(true);
    expect(verifyTls().checked).toBe(true);
  });

  it("an untouched save sends nothing, so no WinRM block either", async () => {
    updateServer.mockResolvedValue({ id: "s1" });
    const onClose = vi.fn();
    render(
      <QueryClientProvider client={new QueryClient()}>
        <CreateServerModal server={STORED} onClose={onClose} />
      </QueryClientProvider>,
    );
    stored = STORED;
    await ready();
    fireEvent.submit(port().form!);
    await waitFor(() => expect(onClose).toHaveBeenCalled());
    expect(updateServer).not.toHaveBeenCalled();
  });

  it("an edit sends only the setting the operator changed", async () => {
    updateServer.mockResolvedValue({ id: "s1" });
    ui(STORED);
    await ready();
    fireEvent.click(verifyTls());
    fireEvent.submit(port().form!);
    await waitFor(() => expect(updateServer).toHaveBeenCalled());
    expect(updateServer.mock.calls[0][1].windows_credentials).toEqual({
      verify_tls: false,
    });
  });

  it("a new server sends every setting", async () => {
    createServer.mockResolvedValue({ id: "s2" });
    ui();
    fireEvent.change(control<HTMLSelectElement>("Driver"), {
      target: { value: "windows_dhcp" },
    });
    fireEvent.change(control<HTMLInputElement>("Username"), {
      target: { value: "CORP\\svc" },
    });
    fireEvent.change(control<HTMLInputElement>("Password"), {
      target: { value: "pw" },
    });
    fireEvent.submit(port().form!);
    await waitFor(() => expect(createServer).toHaveBeenCalled());
    expect(createServer.mock.calls[0][0].windows_credentials).toEqual({
      username: "CORP\\svc",
      password: "pw",
      winrm_port: 5985,
      transport: "ntlm",
      use_tls: false,
      verify_tls: false,
    });
  });
});

describe("a changed WinRM port asks for the stored password", () => {
  const password = () => control<HTMLInputElement>("Password");
  const move = (value: string) =>
    fireEvent.change(port(), { target: { value } });

  it("another port requires it; the stored one does not", async () => {
    ui(STORED);
    await ready();
    expect(password().required).toBe(false);
    move("8099");
    expect(password().required).toBe(true);
    expect(password().placeholder).toMatch(/re-enter/);
    move("5986");
    expect(password().required).toBe(false);
  });

  it("clearing the box is the default port, which is the stored one", async () => {
    ui(STORED);
    await ready();
    move("");
    expect(password().required).toBe(false);
  });
});

describe("a driver switch has no stored credential", () => {
  it("the new driver's token reads as required, not as stored", async () => {
    ui(STORED);
    await ready();
    fireEvent.change(control<HTMLSelectElement>("Driver"), {
      target: { value: "fortigate" },
    });
    expect(screen.queryByText("API token set.")).toBeNull();
    expect(control<HTMLInputElement>("API Token").placeholder).toBe("required");
    fireEvent.change(control<HTMLSelectElement>("Driver"), {
      target: { value: "windows_dhcp" },
    });
    expect(screen.getByText("Credentials set.")).toBeTruthy();
  });
});
