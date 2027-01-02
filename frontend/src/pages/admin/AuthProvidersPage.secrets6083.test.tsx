/**
 * @vitest-environment jsdom
 *
 * A blank secret field keeps the stored secret; only "Clear stored secret"
 * removes it (#6083). The assertions read the request the dialog sends.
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

const api = {
  list: vi.fn(),
  update: vi.fn(),
  create: vi.fn(),
  test: vi.fn(),
  testUnsaved: vi.fn(),
};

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
      list: () => api.list(),
      listMappings: async () => [],
      update: (id: string, body: unknown) => api.update(id, body),
      create: (body: unknown) => api.create(body),
      test: (id: string, body: unknown) => api.test(id, body),
      testUnsaved: (body: unknown) => api.testUnsaved(body),
    },
    groupsApi: { ...actual.groupsApi, list: async () => [] },
  };
});

const { AuthProvidersPage } = await import("./AuthProvidersPage");

const TYPES = [
  {
    type: "ldap",
    config: { host: "ldap.example", port: 636 },
    label: "Service bind password",
    key: "bind_password",
  },
  {
    type: "oidc",
    config: { discovery_url: "https://idp.example/.well-known" },
    label: "Client secret",
    key: "client_secret",
  },
  {
    type: "saml",
    config: { idp_entity_id: "https://idp.example" },
    label: /SP private key/,
    key: "sp_private_key",
  },
  {
    type: "radius",
    config: { server: "radius.example", port: 1812 },
    label: "RADIUS shared secret",
    key: "secret",
  },
  {
    type: "tacacs",
    config: { server: "tacacs.example", port: 49 },
    label: "TACACS+ shared secret",
    key: "secret",
  },
] as const;

function provider(t: (typeof TYPES)[number]) {
  return {
    id: "ap1",
    name: "corp",
    type: t.type,
    is_enabled: false,
    priority: 10,
    config: t.config,
    has_secrets: true,
    auto_create_users: false,
    auto_update_users: false,
    mapping_count: 0,
    created_at: "2026-10-23T00:00:00Z",
    modified_at: "2026-10-23T00:00:00Z",
  };
}

afterEach(() => {
  cleanup();
  Object.values(api).forEach((f) => f.mockReset());
});

function renderPage(rows: unknown[]) {
  api.list.mockResolvedValue(rows);
  api.update.mockResolvedValue(rows[0]);
  api.create.mockResolvedValue(rows[0]);
  api.test.mockResolvedValue({ ok: true, message: "ok", details: {} });
  api.testUnsaved.mockResolvedValue({ ok: true, message: "ok", details: {} });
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

async function openEdit(t: (typeof TYPES)[number]) {
  renderPage([provider(t)]);
  fireEvent.click(await screen.findByTitle("Edit"));
  await screen.findByDisplayValue("corp");
}

const click = (name: string | RegExp) =>
  fireEvent.click(screen.getByRole("button", { name }));
const type = (el: Element, value: string) =>
  fireEvent.change(el, { target: { value } });
const changePriority = () => type(screen.getByDisplayValue("10"), "20");
const clearBox = () => screen.getByRole("checkbox", { name: /Clear stored/ });
const sent = async () => {
  await waitFor(() => expect(api.update).toHaveBeenCalledTimes(1));
  return api.update.mock.calls[0][1];
};

describe.each(TYPES)("edit $type provider secret (#6083)", (t) => {
  it("Replace left blank keeps the stored secret", async () => {
    await openEdit(t);
    click("Replace stored secrets");
    changePriority();
    click("Save");
    expect(await sent()).toEqual({ priority: 20 });
  });

  it("typed and deleted again keeps the stored secret", async () => {
    await openEdit(t);
    click("Replace stored secrets");
    type(screen.getByLabelText(t.label), "x");
    type(screen.getByLabelText(t.label), "");
    changePriority();
    click("Save");
    expect(await sent()).toEqual({ priority: 20 });
  });

  it("a typed value replaces it", async () => {
    await openEdit(t);
    click("Replace stored secrets");
    type(screen.getByLabelText(t.label), "new-value");
    click("Save");
    expect(await sent()).toEqual({ secrets: { [t.key]: "new-value" } });
  });

  it("Clear stored secret removes it, and Save says so first", async () => {
    await openEdit(t);
    fireEvent.click(clearBox());
    expect(screen.getByRole("alert").textContent).toMatch(
      /Saving removes the stored/,
    );
    click("Save and clear secret");
    expect(await sent()).toEqual({ secrets: {} });
  });

  it("unticking Clear keeps the stored secret", async () => {
    await openEdit(t);
    click("Replace stored secrets");
    type(screen.getByLabelText(t.label), "typed");
    fireEvent.click(clearBox());
    fireEvent.click(clearBox());
    changePriority();
    click("Save");
    expect(await sent()).toEqual({ priority: 20 });
  });
});

describe("edit provider secret with a re-entry asked (#6083)", () => {
  const ldap = TYPES[0];
  const save = () =>
    screen.getByRole("button", { name: /^Save/ }) as HTMLButtonElement;
  const insecure = () => screen.getByLabelText(/Ignore TLS certificate errors/);

  it("TLS off and on again, with the field touched, keeps the secret", async () => {
    await openEdit(ldap);
    fireEvent.click(insecure());
    type(screen.getByLabelText(ldap.label), "x");
    type(screen.getByLabelText(ldap.label), "");
    expect(save().disabled).toBe(true);
    fireEvent.click(insecure());
    changePriority();
    click("Save");
    // The ticks leave the config rewritten with its defaults; no secrets.
    const body = await sent();
    expect(body.priority).toBe(20);
    expect(body).not.toHaveProperty("secrets");
  });

  it("a blank field blocks Save; Clear is the explicit way past", async () => {
    await openEdit(ldap);
    type(screen.getByDisplayValue("ldap.example"), "other.example");
    expect(save().disabled).toBe(true);
    fireEvent.click(clearBox());
    expect(save().disabled).toBe(false);
    click("Save and clear secret");
    const body = await sent();
    expect(body.secrets).toEqual({});
    expect(body.config.host).toBe("other.example");
  });

  it("another address drops a ticked Clear", async () => {
    await openEdit(ldap);
    fireEvent.click(clearBox());
    type(screen.getByDisplayValue("ldap.example"), "other.example");
    expect((clearBox() as HTMLInputElement).checked).toBe(false);
    expect(save().disabled).toBe(true);
  });
});

describe("Test connection follows what Save would do (#6083)", () => {
  const ldap = TYPES[0];

  it("Replace left blank tests with the stored secret", async () => {
    await openEdit(ldap);
    click("Replace stored secrets");
    click("Test service bind");
    await waitFor(() => expect(api.testUnsaved).toHaveBeenCalledTimes(1));
    expect(api.testUnsaved.mock.calls[0][0]).toMatchObject({
      provider_id: "ap1",
      secrets: {},
    });
  });

  it("a typed value is tested unsaved", async () => {
    await openEdit(ldap);
    click("Replace stored secrets");
    type(screen.getByLabelText(ldap.label), "new-value");
    click("Test service bind");
    await waitFor(() => expect(api.testUnsaved).toHaveBeenCalledTimes(1));
    expect(api.testUnsaved.mock.calls[0][0].secrets).toEqual({
      bind_password: "new-value",
    });
  });

  it("with Clear ticked it tests without a secret", async () => {
    await openEdit(ldap);
    fireEvent.click(clearBox());
    click("Test service bind");
    await waitFor(() => expect(api.testUnsaved).toHaveBeenCalledTimes(1));
    expect(api.testUnsaved.mock.calls[0][0].secrets).toEqual({});
    expect(api.testUnsaved.mock.calls[0][0]).toMatchObject({
      provider_id: "ap1",
      clear_secrets: true,
    });
  });
});

describe("Test connection is about what the dialog shows (#6414)", () => {
  const ldap = TYPES[0];

  it.each(TYPES)("$type: sends the form, not the stored row", async (t) => {
    await openEdit(t);
    click(/^(Test service bind|Probe (discovery|metadata|RADIUS|TACACS))/);
    await waitFor(() => expect(api.testUnsaved).toHaveBeenCalledTimes(1));
    expect(api.testUnsaved.mock.calls[0][0]).toMatchObject({
      type: t.type,
      config: t.config,
      secrets: {},
      provider_id: "ap1",
    });
    expect(api.test).not.toHaveBeenCalled();
  });

  it("names the provider when it has no stored secret", async () => {
    renderPage([{ ...provider(TYPES[0]), has_secrets: false }]);
    fireEvent.click(await screen.findByTitle("Edit"));
    await screen.findByDisplayValue("corp");
    click("Test service bind");
    await waitFor(() => expect(api.testUnsaved).toHaveBeenCalledTimes(1));
    expect(api.testUnsaved.mock.calls[0][0]).toMatchObject({
      provider_id: "ap1",
      clear_secrets: false,
    });
  });

  it("tests a changed setting that is not saved yet", async () => {
    await openEdit(ldap);
    type(screen.getByLabelText(/User search base DN/), "ou=new,dc=example");
    click("Test service bind");
    await waitFor(() => expect(api.testUnsaved).toHaveBeenCalledTimes(1));
    expect(api.testUnsaved.mock.calls[0][0].config).toMatchObject({
      user_base_dn: "ou=new,dc=example",
    });
  });

  it("drops the answer once a setting changes", async () => {
    await openEdit(ldap);
    click("Test service bind");
    await screen.findByRole("status");
    changePriority();
    expect(screen.getByRole("status")).toBeTruthy();
    type(screen.getByDisplayValue("ldap.example"), "other.example");
    expect(screen.queryByRole("status")).toBeNull();
  });
});

describe("create is unchanged (#6083)", () => {
  it("offers no Clear box and sends null for a blank secret", async () => {
    renderPage([]);
    fireEvent.click(
      await screen.findByRole("button", { name: /Add Provider/ }),
    );
    expect(screen.queryByRole("checkbox", { name: /Clear stored/ })).toBeNull();
    type(screen.getByLabelText("Name"), "new");
    click("Save");
    await waitFor(() => expect(api.create).toHaveBeenCalledTimes(1));
    expect(api.create.mock.calls[0][0].secrets).toBeNull();
  });
});
