/**
 * @vitest-environment jsdom
 *
 * #6771: changing the type in Add Provider starts the new type with its own
 * settings, keeping only what was typed into a setting both types have.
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

const create = vi.fn();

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
      list: async () => [],
      create: (body: unknown) => create(body),
    },
    groupsApi: { ...actual.groupsApi, list: async () => [] },
  };
});

const { AuthProvidersPage } = await import("./AuthProvidersPage");

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

async function openAdd() {
  create.mockImplementation(async () => ({}));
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
  fireEvent.click(
    await screen.findByRole("button", { name: /Add Provider|New Provider/ }),
  );
  type("Name", "new-provider");
}

const box = (label: string) => screen.getByLabelText<HTMLInputElement>(label);
const type = (label: string, value: string) =>
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
const choose = (kind: string) => type("Type", kind);
const saved = async () => {
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(() => expect(create).toHaveBeenCalledTimes(1));
  return create.mock.calls[0][0];
};

describe("changing the type in Add Provider (#6771)", () => {
  it.each([
    ["radius", "tacacs", "RADIUS server", "TACACS+ server", "49", "priv-lvl"],
    [
      "tacacs",
      "radius",
      "TACACS+ server",
      "RADIUS server",
      "1812",
      "Filter-Id",
    ],
  ])(
    "from %s to %s keeps the typed address and nothing else",
    async (from, to, fromLabel, toLabel, port, group) => {
      await openAdd();
      choose(from);
      type(fromLabel, "192.0.2.9");
      choose(to);
      expect(box(toLabel).value).toBe("192.0.2.9");
      expect(box(to === "radius" ? "Auth port" : "Port").value).toBe(port);
      const { config } = await saved();
      expect(config.server).toBe("192.0.2.9");
      expect(config.port).toBe(Number(port));
      expect(config.attr_groups).toBe(group);
      if (to === "tacacs") {
        expect(config).not.toHaveProperty("retries");
        expect(config).not.toHaveProperty("nas_identifier");
      }
    },
  );

  it("from LDAP, hands on neither its port nor its own settings", async () => {
    await openAdd();
    type("LDAP host", "192.0.2.5");
    choose("tacacs");
    expect(box("Port").value).toBe("49");
    const { config } = await saved();
    expect(config).toEqual({
      server: "",
      port: 49,
      backup_servers: "",
      timeout: 5,
      attr_groups: "priv-lvl",
    });
  });

  it("keeps a typed port and finds it all again on the way back", async () => {
    await openAdd();
    choose("radius");
    type("RADIUS server", "192.0.2.9");
    type("Auth port", "1645");
    type("Retries", "7");
    choose("tacacs");
    expect(box("Port").value).toBe("1645");
    choose("ldap");
    choose("radius");
    expect(box("RADIUS server").value).toBe("192.0.2.9");
    expect(box("Auth port").value).toBe("1645");
    expect(box("Retries").value).toBe("7");
  });

  it("forgets a value the operator took back", async () => {
    await openAdd();
    choose("radius");
    type("Auth port", "1645");
    choose("tacacs");
    type("Port", "49");
    choose("radius");
    expect(box("Auth port").value).toBe("1812");
  });
});
