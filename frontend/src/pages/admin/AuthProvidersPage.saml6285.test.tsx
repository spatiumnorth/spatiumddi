/**
 * @vitest-environment jsdom
 *
 * The SAML fields for the SP certificate and the NameID format, in the create
 * and the edit dialog (#6285).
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
const update = vi.fn();
const PROVIDER = {
  id: "ap1",
  name: "campus",
  type: "saml",
  is_enabled: true,
  priority: 10,
  // Saved before the two fields existed.
  config: { idp_entity_id: "https://idp.example.org/shibboleth" },
  has_secrets: false,
  auto_create_users: true,
  auto_update_users: true,
  mapping_count: 0,
  created_at: "2026-12-01T00:00:00Z",
  modified_at: "2026-12-01T00:00:00Z",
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
      list: async () => [PROVIDER],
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
  create.mockReset();
  update.mockReset();
});

const CERT = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";
const WARNING = /username_collision/;

function mount() {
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

async function openEdit() {
  update.mockResolvedValue(PROVIDER);
  mount();
  fireEvent.click(await screen.findByTitle(/Edit/));
  await screen.findByDisplayValue("campus");
}

const format = () =>
  screen.getByLabelText("NameID format") as HTMLSelectElement;

describe("SAML provider dialog (#6285)", () => {
  it("creates a provider with an SP certificate and a persistent NameID", async () => {
    create.mockResolvedValue(PROVIDER);
    mount();
    fireEvent.click(
      await screen.findByRole("button", { name: /Add Provider/ }),
    );
    fireEvent.change(screen.getByLabelText("Name"), {
      target: { value: "campus" },
    });
    fireEvent.change(screen.getByLabelText("Type"), {
      target: { value: "saml" },
    });
    expect(format().value).toBe("emailAddress");
    fireEvent.change(screen.getByLabelText("SP certificate (PEM, optional)"), {
      target: { value: CERT },
    });
    fireEvent.change(format(), { target: { value: "persistent" } });
    // Nothing to orphan on a provider that does not exist yet.
    expect(screen.queryByText(WARNING)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(create).toHaveBeenCalledTimes(1));
    expect(create.mock.calls[0][0].config).toMatchObject({
      sp_x509_cert: CERT,
      nameid_format: "persistent",
    });
  });

  it("warns before changing the NameID format of a saved provider", async () => {
    await openEdit();
    expect(format().value).toBe("emailAddress");
    expect(screen.queryByText(WARNING)).toBeNull();
    fireEvent.change(format(), { target: { value: "persistent" } });
    expect(screen.getByText(WARNING).getAttribute("role")).toBe("alert");
    fireEvent.change(format(), { target: { value: "emailAddress" } });
    expect(screen.queryByText(WARNING)).toBeNull();
  });

  it("saves the SP certificate without touching the secrets", async () => {
    await openEdit();
    fireEvent.change(screen.getByLabelText("SP certificate (PEM, optional)"), {
      target: { value: CERT },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(update).toHaveBeenCalledTimes(1));
    expect(Object.keys(update.mock.calls[0][1])).toEqual(["config"]);
    expect(update.mock.calls[0][1].config.sp_x509_cert).toBe(CERT);
  });
});
