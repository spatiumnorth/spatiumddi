/**
 * @vitest-environment jsdom
 *
 * Windows DNS: the edit dialog shows the stored WinRM settings and an
 * untouched save keeps them (it sends no windows_credentials block).
 */
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { DNSServer } from "@/lib/api";

const createServer = vi.fn();
const updateServer = vi.fn();
const testWindows = vi.fn();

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
      listGroups: () => Promise.resolve([]),
      // The edit dialog reads the server fresh on open (#3379).
      listServers: () => Promise.resolve([STORED]),
      createServer: (...a: unknown[]) => createServer(...a),
      updateServer: (...a: unknown[]) => updateServer(...a),
      testWindowsCredentials: (...a: unknown[]) => testWindows(...a),
    },
  };
});

const { ServerModal } = await import("./DNSPage");

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

const STORED = {
  id: "s1",
  group_id: "g1",
  name: "win-dns1",
  driver: "windows_dns",
  host: "dc1.corp.example",
  port: 53,
  api_port: null,
  roles: [],
  notes: "",
  is_enabled: true,
  is_primary: true,
  has_credentials: true,
  winrm_settings: {
    winrm_port: 5986,
    transport: "credssp",
    use_tls: true,
    verify_tls: true,
  },
} as unknown as DNSServer;

function ui(server?: DNSServer, onClose: () => void = () => {}) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <ServerModal groupId="g1" server={server} onClose={onClose} />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}
const control = <T extends HTMLElement>(label: string) =>
  screen.getByText(label, { selector: "label" }).nextElementSibling as T;
const port = () => control<HTMLInputElement>("WinRM Port");
const transport = () => control<HTMLSelectElement>("Auth Transport");
const useTls = () => control<HTMLInputElement>("Use HTTPS (port 5986)");
const verifyTls = () => control<HTMLInputElement>("Verify TLS certificate");

describe("Windows DNS WinRM settings round-trip", () => {
  it("the edit dialog shows the stored settings", async () => {
    ui(STORED);
    await screen.findByText("WinRM Port", { selector: "label" });
    expect(port().value).toBe("5986");
    expect(transport().value).toBe("credssp");
    expect(useTls().checked).toBe(true);
    expect(verifyTls().checked).toBe(true);
  });

  it("an untouched save sends nothing (no WinRM block) and closes", async () => {
    updateServer.mockResolvedValue({ id: "s1" });
    const onClose = vi.fn();
    ui(STORED, onClose);
    await screen.findByText("WinRM Port", { selector: "label" });
    fireEvent.submit(port().form!);
    await waitFor(() => expect(onClose).toHaveBeenCalled());
    expect(updateServer).not.toHaveBeenCalled();
  });

  it("an edit sends only the setting the operator changed", async () => {
    updateServer.mockResolvedValue({ id: "s1" });
    ui(STORED);
    await screen.findByText("WinRM Port", { selector: "label" });
    fireEvent.change(transport(), { target: { value: "ntlm" } });
    fireEvent.submit(port().form!);
    await waitFor(() => expect(updateServer).toHaveBeenCalled());
    expect(updateServer.mock.calls[0][2].windows_credentials).toEqual({
      transport: "ntlm",
    });
  });

  it("a new server sends every setting", async () => {
    createServer.mockResolvedValue({ id: "s2" });
    ui();
    fireEvent.change(control<HTMLInputElement>("Name"), {
      target: { value: "win-dns2" },
    });
    fireEvent.change(control<HTMLSelectElement>("Driver"), {
      target: { value: "windows_dns" },
    });
    fireEvent.change(control<HTMLInputElement>("Host / IP"), {
      target: { value: "dc2.corp.example" },
    });
    fireEvent.change(control<HTMLInputElement>("Username"), {
      target: { value: "CORP\\svc" },
    });
    fireEvent.change(control<HTMLInputElement>("Password"), {
      target: { value: "pw" },
    });
    fireEvent.submit(port().form!);
    await waitFor(() => expect(createServer).toHaveBeenCalled());
    expect(createServer.mock.calls[0][1].windows_credentials).toEqual({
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
    await screen.findByText("WinRM Port", { selector: "label" });
    expect(password().required).toBe(false);
    move("8099");
    expect(password().required).toBe(true);
    expect(password().placeholder).toMatch(/re-enter/);
    move("5986");
    expect(password().required).toBe(false);
  });

  it("the old address put back empties the typed sign-in (#6711)", async () => {
    ui(STORED);
    await screen.findByText("WinRM Port", { selector: "label" });
    const host = () => control<HTMLInputElement>("Host / IP");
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
    await screen.findByText("WinRM Port", { selector: "label" });
    move("");
    expect(password().required).toBe(false);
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
    await screen.findByText("WinRM Port", { selector: "label" });
    expect(await press()).toEqual({
      host: STORED.host,
      server_id: "s1",
      credentials: shown,
    });
    expect(screen.getByText("will use stored credentials")).toBeTruthy();
  });

  it("sends the changed transport and TLS boxes", async () => {
    ui(STORED);
    await screen.findByText("WinRM Port", { selector: "label" });
    fireEvent.change(transport(), { target: { value: "ntlm" } });
    expect((await press()).credentials).toEqual({
      ...shown,
      transport: "ntlm",
    });
  });

  const username = () => control<HTMLInputElement>("Username");

  it("another port waits for the user name and the password", async () => {
    ui(STORED);
    await screen.findByText("WinRM Port", { selector: "label" });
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
    await screen.findByText("WinRM Port", { selector: "label" });
    fireEvent.click(verifyTls());
    expect(button().disabled).toBe(true);
    fireEvent.change(password(), { target: { value: "typed" } });
    expect(button().disabled).toBe(true);
    fireEvent.change(username(), { target: { value: "svc" } });
    expect((await press()).credentials.verify_tls).toBe(false);
  });
});
