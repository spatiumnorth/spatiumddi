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
const testWindows = vi.fn();
const testFortigate = vi.fn();
// Edit reads the server fresh on open (#3739).
let stored: unknown;
vi.mock("@/lib/api", () => ({
  formatApiError: (e: unknown) => String(e),
  dhcpApi: {
    listGroups: () => Promise.resolve([]),
    getServer: () => Promise.resolve(stored),
    createServer: (...a: unknown[]) => createServer(...a),
    updateServer: (...a: unknown[]) => updateServer(...a),
    testWindowsCredentials: (...a: unknown[]) => testWindows(...a),
    testFortigateCredentials: (...a: unknown[]) => testFortigate(...a),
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

  it("the old address put back empties the typed sign-in (#6711)", async () => {
    ui(STORED);
    await ready();
    const host = () => control<HTMLInputElement>("Host");
    const username = () => control<HTMLInputElement>("Username");
    fireEvent.change(host(), { target: { value: "other.corp.example" } });
    fireEvent.change(username(), { target: { value: "CORP\\svc" } });
    fireEvent.change(password(), { target: { value: "typed" } });
    fireEvent.change(host(), { target: { value: STORED.host } });
    expect(username().value).toBe("");
    expect(password().value).toBe("");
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

describe("Test Connection tests what the dialog shows (#6300)", () => {
  const password = () => control<HTMLInputElement>("Password");
  const button = () =>
    screen.getByRole<HTMLButtonElement>("button", { name: "Test Connection" });
  const press = async () => {
    testWindows.mockResolvedValue({ ok: true, message: "reached" });
    fireEvent.click(button());
    await waitFor(() => expect(testWindows).toHaveBeenCalled());
    return testWindows.mock.calls[0][0];
  };
  const shown = {
    winrm_port: 5986,
    transport: "credssp",
    use_tls: true,
    verify_tls: true,
  };

  it("an untouched dialog sends the stored settings and no secret", async () => {
    ui(STORED);
    await ready();
    expect(await press()).toEqual({
      host: STORED.host,
      server_id: "s1",
      credentials: shown,
    });
    expect(screen.getByText("will use stored credentials")).toBeTruthy();
  });

  it("sends the changed transport and TLS boxes", async () => {
    ui(STORED);
    await ready();
    fireEvent.change(transport(), { target: { value: "ntlm" } });
    expect((await press()).credentials).toEqual({
      ...shown,
      transport: "ntlm",
    });
  });

  const username = () => control<HTMLInputElement>("Username");

  it("another port waits for the user name and the password", async () => {
    ui(STORED);
    await ready();
    fireEvent.change(port(), { target: { value: "8099" } });
    expect(password().required).toBe(true);
    expect(username().required).toBe(true);
    expect(button().disabled).toBe(true);
    expect(screen.queryByText("will use stored credentials")).toBeNull();
    fireEvent.change(password(), { target: { value: "typed" } });
    expect(button().disabled).toBe(true);
    expect(screen.queryByText("will use the stored user name")).toBeNull();
    fireEvent.change(username(), { target: { value: "CORP\\svc" } });
    expect(button().disabled).toBe(false);
    expect(await press()).toEqual({
      host: STORED.host,
      server_id: "s1",
      credentials: {
        ...shown,
        winrm_port: 8099,
        username: "CORP\\svc",
        password: "typed",
      },
    });
  });

  it("a less strict certificate check waits for both too", async () => {
    ui(STORED);
    await ready();
    fireEvent.click(verifyTls());
    expect(button().disabled).toBe(true);
    fireEvent.change(password(), { target: { value: "typed" } });
    expect(button().disabled).toBe(true);
    fireEvent.change(username(), { target: { value: "svc" } });
    expect((await press()).credentials.verify_tls).toBe(false);
  });
});

describe("the FortiGate test sends the boxes with the stored token", () => {
  const FG = {
    id: "s9",
    name: "fw1",
    description: "",
    driver: "fortigate",
    host: "fw01.corp.example",
    port: 443,
    server_group_id: null,
    ha_peer_url: "",
    has_credentials: true,
    verify_tls: false,
    vdom: "lab",
  } as unknown as DHCPServer;

  it("sends VDOM and Verify TLS, and no token", async () => {
    testFortigate.mockResolvedValue({ ok: true, message: "reached" });
    ui(FG);
    fireEvent.click(await screen.findByLabelText("Verify TLS certificate"));
    fireEvent.click(screen.getByRole("button", { name: "Test Connection" }));
    await waitFor(() => expect(testFortigate).toHaveBeenCalled());
    expect(testFortigate.mock.calls[0][0]).toEqual({
      host: "fw01.corp.example",
      port: 443,
      server_id: "s9",
      credentials: { vdom: "lab", verify_tls: true },
    });
  });
});

// #6767: an empty credential stops the Save at its box, as Name and Host do,
// not with a "Failed to save server" that names nothing.
describe("New DHCP Server required credentials (#6767)", () => {
  it.each([
    ["windows_dhcp", ["Username", "Password"]],
    ["fortigate", ["API Token"]],
  ])("%s marks its empty credential boxes", (driver, labels) => {
    ui();
    fireEvent.change(control<HTMLSelectElement>("Driver"), {
      target: { value: driver },
    });
    for (const label of labels) {
      const box = control<HTMLInputElement>(label);
      expect(box.required).toBe(true);
      expect(box.validity.valueMissing).toBe(true);
    }
    expect(createServer).not.toHaveBeenCalled();
  });
});
