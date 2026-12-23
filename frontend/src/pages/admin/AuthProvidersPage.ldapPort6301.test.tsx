/**
 * @vitest-environment jsdom
 *
 * #6301: an LDAP provider without a stored port shows the port sign-in uses,
 * and the config gets a port only when somebody types one.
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

const update = vi.fn();
const create = vi.fn();
let provider: Record<string, unknown>;
const row = (config: Record<string, unknown>) => ({
  id: "ap1",
  name: "corp-ldap",
  type: "ldap",
  is_enabled: false,
  priority: 10,
  config: { host: "192.0.2.5", bind_dn: "cn=svc", ...config },
  has_secrets: true,
  auto_create_users: false,
  auto_update_users: false,
  mapping_count: 0,
  created_at: "2026-10-23T00:00:00Z",
  modified_at: "2026-10-23T00:00:00Z",
});

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      me: async () => ({ is_superadmin: true }),
    },
    authProvidersApi: {
      ...actual.authProvidersApi,
      list: async () => [provider],
      listMappings: async () => [],
      create: (body: unknown) => create(body),
      update: (id: string, body: unknown) => update(id, body),
    },
    groupsApi: { ...actual.groupsApi, list: async () => [] },
  };
});

const { AuthProvidersPage } = await import("./AuthProvidersPage");

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

function page() {
  update.mockImplementation(async () => provider);
  create.mockImplementation(async () => provider);
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter>
        <AuthProvidersPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}
async function openEdit(config: Record<string, unknown>) {
  provider = row(config);
  page();
  fireEvent.click(await screen.findByTitle(/Edit/));
  await screen.findByDisplayValue("corp-ldap");
}
const port = () => screen.getByLabelText<HTMLInputElement>("Port");
const type = (label: string | RegExp, value: string) =>
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
const save = () =>
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
const sentConfig = async () => {
  save();
  await waitFor(() => expect(update).toHaveBeenCalledTimes(1));
  return update.mock.calls[0][1].config;
};

describe("an LDAP provider without a stored port (#6301)", () => {
  it.each([
    [{ use_ssl: false }, "389"],
    [{ use_ssl: false, start_tls: true }, "389"],
    [{ use_ssl: true }, "636"],
    [{}, "636"],
  ])("%o shows %s", async (config, shown) => {
    await openEdit(config);
    expect(port().value).toBe(shown);
  });

  it("an edit of another field adds no port and asks for no secret", async () => {
    await openEdit({ use_ssl: false });
    type(/User filter/, "(uid={username})");
    expect(screen.queryByText(/Re-enter the credential/)).toBeNull();
    const config = await sentConfig();
    expect(config.user_filter).toBe("(uid={username})");
    expect(config).not.toHaveProperty("port");
    expect(update.mock.calls[0][1]).not.toHaveProperty("secrets");
  });

  it("toggling SSL moves the shown default and stores none", async () => {
    await openEdit({ use_ssl: false });
    fireEvent.click(screen.getByLabelText(/Use SSL/));
    expect(port().value).toBe("636");
    type("Service bind password", "typed");
    expect(await sentConfig()).not.toHaveProperty("port");
  });

  it("a typed port is saved", async () => {
    await openEdit({ use_ssl: false });
    type("Port", "1389");
    type("Service bind password", "typed");
    expect((await sentConfig()).port).toBe(1389);
  });

  it("emptying the box leaves the port out and shows the default again", async () => {
    await openEdit({ use_ssl: false, port: 1389 });
    type("Port", "");
    expect(port().value).toBe("");
    fireEvent.blur(port());
    expect(port().value).toBe("389");
    type("Service bind password", "typed");
    expect(await sentConfig()).not.toHaveProperty("port");
  });

  it("a stored port stays as it is", async () => {
    await openEdit({ use_ssl: false, port: 1389 });
    expect(port().value).toBe("1389");
    type(/User filter/, "(uid={username})");
    expect((await sentConfig()).port).toBe(1389);
  });

  it("a new provider is saved without a port unless one is typed", async () => {
    provider = row({});
    page();
    fireEvent.click(
      await screen.findByRole("button", { name: /Add Provider|New Provider/ }),
    );
    type("Name", "new-ldap");
    expect(port().value).toBe("636");
    save();
    await waitFor(() => expect(create).toHaveBeenCalledTimes(1));
    expect(create.mock.calls[0][0].config).not.toHaveProperty("port");
  });
});

describe.each([
  ["radius", "Auth port", ["Auth port", "Timeout (seconds)", "Retries"]],
  ["tacacs", "Port", ["Port", "Timeout (seconds)"]],
])("an emptied %s number box (#6302)", (kind, portLabel, labels) => {
  const stored = { server: "192.0.2.6", port: 1645, timeout: 9, retries: 2 };

  it("stores no value instead of 0", async () => {
    provider = { ...row({}), type: kind, config: stored };
    page();
    fireEvent.click(await screen.findByTitle(/Edit/));
    await screen.findByDisplayValue("corp-ldap");
    for (const label of labels) {
      const box = screen.getByLabelText<HTMLInputElement>(label);
      type(label, "");
      expect(box.value).toBe("");
      fireEvent.blur(box);
    }
    // The default sign-in uses is shown once the box loses the focus.
    expect(screen.getByLabelText<HTMLInputElement>(portLabel).value).toBe(
      kind === "radius" ? "1812" : "49",
    );
    // The port moved, so the shared secret is asked for again.
    type(/Shared secret/i, "typed");
    const config = await sentConfig();
    for (const key of ["port", "timeout"]) expect(config[key]).not.toBe(0);
    if (kind === "radius") expect(config.retries).not.toBe(0);
  });
});
