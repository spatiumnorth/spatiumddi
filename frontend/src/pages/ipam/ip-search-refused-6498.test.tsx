/**
 * @vitest-environment jsdom
 *
 * "Find IP addresses across all subnets" takes read on IP addresses as a type
 * (`GET /ipam/addresses/search`, #3058). It was offered to a holder of a grant
 * on one subnet, who was refused, and under the refusal the dialog said
 * "Showing 0-0 of 0 matches" and "No IP addresses match." (#6498). Real
 * `usePermissions`.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { IPSpace } from "@/lib/api";

type Answer = (...args: unknown[]) => unknown;
const answers: Record<string, Record<string, Answer>> = {};

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const pending = () => new Promise(() => {});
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
                : (...args: unknown[]) =>
                    (answers[name]?.[method] ?? pending)(...args),
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { IPAMPage } = await import("./IPAMPage");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
  sessionStorage.clear();
});

const space = {
  id: "sp-1",
  name: "lab-space",
  description: "",
  custom_fields: {},
  tags: {},
} as unknown as IPSpace;

type G = [string, string, string | null];

const NAME = "Find IP addresses across all subnets";

function signInAs(grants: G[], search: Answer) {
  answers.authApi = {
    myPermissions: () =>
      Promise.resolve({
        is_superadmin: false,
        grants: grants.map(([action, resource_type, resource_id]) => ({
          action,
          resource_type,
          resource_id,
        })),
      }),
  };
  answers.ipamApi = {
    listSpaces: () => Promise.resolve([space]),
    getSpace: () => Promise.resolve(space),
    listBlocks: () => Promise.resolve([]),
    listSubnets: () => Promise.resolve([]),
    searchAddresses: search,
  };
}

function show() {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={["/ipam"]}>
        <IPAMPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const button = () =>
  screen.findByRole("button", { name: NAME }, { timeout: 4000 });

async function search() {
  show();
  const opener = (await button()) as HTMLButtonElement;
  await vi.waitFor(() => expect(opener.disabled).toBe(false));
  fireEvent.click(opener);
  const dialog = await screen.findByRole("dialog", {
    name: /Find IP addresses/,
  });
  fireEvent.change(within(dialog).getByRole("textbox"), {
    target: { value: "app01" },
  });
  fireEvent.click(within(dialog).getByRole("button", { name: "Search" }));
  return dialog;
}

describe("the address search (#6498)", () => {
  it("is not offered to a reader of one subnet, with the reason", async () => {
    signInAs([["read", "subnet", "sn-1"]], () => Promise.resolve());
    show();
    const opener = (await button()) as HTMLButtonElement;
    await vi.waitFor(() =>
      expect(opener.title).toBe("Requires read permission on IP addresses"),
    );
    expect(opener.disabled).toBe(true);
  });

  it.each([
    [403, "Permission denied: need 'read' on each of ['ip_address']"],
    [500, "database unavailable"],
  ])(
    "counts nothing and claims no 'no match' after a %i",
    async (status, detail) => {
      signInAs([["read", "ip_address", null]], () =>
        Promise.reject({ response: { status, data: { detail } } }),
      );
      const dialog = await search();
      await within(dialog).findByText(detail, {}, { timeout: 4000 });
      expect(within(dialog).queryByText(/Showing/)).toBeNull();
      expect(within(dialog).queryByText("No IP addresses match.")).toBeNull();
    },
  );

  it("still says that nothing matches when the search answered so", async () => {
    signInAs([["read", "ip_address", null]], () =>
      Promise.resolve({ items: [], total: 0, limit: 100, offset: 0 }),
    );
    const dialog = await search();
    await within(dialog).findByText(
      "No IP addresses match.",
      {},
      { timeout: 4000 },
    );
  });
});
