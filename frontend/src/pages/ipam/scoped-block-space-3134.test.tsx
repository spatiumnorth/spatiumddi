/**
 * @vitest-environment jsdom
 *
 * A holder whose grant names ONE block, space, customer, site or provider can
 * reach that item in the console and edit it (#3134, the console half of
 * #3039).
 *
 * The API lets `{read|write, ip_block, X}` through to `GET /blocks` (narrowed
 * to X) and `GET`/`PUT /blocks/X`, while `GET /spaces` and `GET /subnets`
 * answer 403. The console used to show only "You don't have permission to see
 * IP spaces", wait for all three lists before opening `?block=X`, and ask
 * "write on IP blocks" with no id for Edit, which a scoped grant never
 * matches. Likewise Edit Space and the customer / site / provider row Edit.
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
import type { IPBlock, IPSpace } from "@/lib/api";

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
const { CustomersPage } = await import("../network/CustomersPage");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
  sessionStorage.clear();
});

const block = {
  id: "blk-x",
  space_id: "sp-1",
  parent_block_id: null,
  network: "10.88.0.0/16",
  name: "team-block",
  description: "",
  dns_group_ids: [],
  custom_fields: {},
  tags: {},
} as unknown as IPBlock;

const space = {
  id: "sp-x",
  name: "team-space",
  description: "",
  custom_fields: {},
  tags: {},
} as unknown as IPSpace;

const refused = () =>
  Promise.reject(
    Object.assign(new Error("forbidden"), {
      response: { status: 403, data: { detail: "Permission denied" } },
    }),
  );

function grants(type: string, readId: string, writeId = readId) {
  return () =>
    Promise.resolve({
      is_superadmin: false,
      grants: [
        { action: "read", resource_type: type, resource_id: readId },
        { action: "write", resource_type: type, resource_id: writeId },
      ],
    });
}

function mount(ui: React.ReactNode, url = "/") {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[url]}>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

const settle = () => new Promise((r) => setTimeout(r, 50));

function blockScoped(
  writeId = "blk-x",
  typeLevel: string[] = [],
  scoped: string[] = [],
) {
  answers.authApi = {
    myPermissions: () =>
      Promise.resolve({
        is_superadmin: false,
        grants: [
          { action: "read", resource_type: "ip_block", resource_id: "blk-x" },
          { action: "write", resource_type: "ip_block", resource_id: writeId },
          ...scoped.map((a) => ({
            action: a,
            resource_type: "ip_block",
            resource_id: "blk-x",
          })),
          ...typeLevel.map((a) => ({
            action: a,
            resource_type: "ip_block",
            resource_id: null,
          })),
        ],
      }),
  };
  answers.ipamApi = {
    listSpaces: refused,
    listSubnets: refused,
    listBlocks: () => Promise.resolve([block]),
    getBlock: () => Promise.resolve(block),
  };
}

describe("a grant scoped to one block", () => {
  it("lists the block under the refused spaces and opens it with Edit enabled", async () => {
    blockScoped();
    mount(<IPAMPage />, "/ipam");

    const list = await screen.findByRole("list", {
      name: "Blocks and subnets you can open",
    });
    fireEvent.click(within(list).getByText("10.88.0.0/16"));

    const edit = (await screen.findByRole("button", {
      name: "Edit",
    })) as HTMLButtonElement;
    await waitFor(() => expect(edit.disabled).toBe(false));
  });

  it("opens /ipam?block=X although spaces and subnets are refused", async () => {
    blockScoped();
    mount(<IPAMPage />, "/ipam?block=blk-x");

    const edit = (await screen.findByRole("button", {
      name: "Edit",
    })) as HTMLButtonElement;
    await waitFor(() => expect(edit.disabled).toBe(false));
    // The structural tools stay on the type-level write the server asks.
    expect(
      (
        screen.getByRole("button", {
          name: "Add child block",
        }) as HTMLButtonElement
      ).disabled,
    ).toBe(true);
  });

  it("keeps Edit disabled when the write grant names a different block", async () => {
    blockScoped("blk-other");
    mount(<IPAMPage />, "/ipam?block=blk-x");

    const edit = (await screen.findByRole("button", {
      name: "Edit",
    })) as HTMLButtonElement;
    await settle();
    expect(edit.disabled).toBe(true);
  });
});

async function openDanger(editName: string, deleteName: string) {
  const edit = (await screen.findByRole("button", {
    name: editName,
  })) as HTMLButtonElement;
  await waitFor(() => expect(edit.disabled).toBe(false));
  fireEvent.click(edit);
  fireEvent.click(
    await screen.findByText("Danger zone", {}, { timeout: 4000 }),
  );
  return (await screen.findByRole("button", {
    name: deleteName,
  })) as HTMLButtonElement;
}

describe("the Danger zone of the Edit block dialog", () => {
  it("is disabled, with the reason, for a holder without delete", async () => {
    blockScoped();
    mount(<IPAMPage />, "/ipam?block=blk-x");
    const del = await openDanger("Edit", "Delete this block…");
    await settle();
    expect(del.disabled).toBe(true);
    expect(del.title).toBe("Requires delete permission on IP blocks");
  });

  it("stays disabled for a delete grant scoped to that one block (the server asks for every block)", async () => {
    blockScoped("blk-x", [], ["delete"]);
    mount(<IPAMPage />, "/ipam?block=blk-x");
    const del = await openDanger("Edit", "Delete this block…");
    await settle();
    expect(del.disabled).toBe(true);
    expect(del.title).toBe("Requires delete permission on IP blocks");
  });

  it("is enabled for a holder with delete over every block", async () => {
    blockScoped("blk-x", ["delete"]);
    mount(<IPAMPage />, "/ipam?block=blk-x");
    const del = await openDanger("Edit", "Delete this block…");
    await settle();
    expect(del.disabled).toBe(false);
  });

  it("closes the Move to Trash dialog after a delete although the spaces list is refused", async () => {
    blockScoped("blk-x", ["delete"]);
    answers.ipamApi.deleteBlock = () => Promise.resolve(undefined);
    mount(<IPAMPage />, "/ipam?block=blk-x");
    const del = await openDanger("Edit", "Delete this block…");
    await waitFor(() => expect(del.disabled).toBe(false));
    fireEvent.click(del);
    fireEvent.click(await screen.findByText("Continue"));
    fireEvent.click(await screen.findByRole("checkbox"));
    fireEvent.click(screen.getByRole("button", { name: "Move to Trash" }));
    await waitFor(() => expect(screen.queryByRole("checkbox")).toBeNull());
    expect(screen.queryByText("Edit")).toBeNull();
  });
});

describe("a grant scoped to one space", () => {
  function spaceScoped(typeLevel: string[] = [], scoped: string[] = []) {
    answers.authApi = {
      myPermissions: () =>
        Promise.resolve({
          is_superadmin: false,
          grants: [
            ...["read", "write", ...scoped].map((action) => ({
              action,
              resource_type: "ip_space",
              resource_id: "sp-x",
            })),
            ...typeLevel.map((action) => ({
              action,
              resource_type: "ip_space",
              resource_id: null,
            })),
          ],
        }),
    };
    answers.ipamApi = {
      listSpaces: () => Promise.resolve([space]),
      getSpace: () => Promise.resolve(space),
      listBlocks: refused,
      listSubnets: refused,
    };
  }

  it("disables the Edit IP Space Danger zone delete, with the reason", async () => {
    spaceScoped();
    mount(<IPAMPage />, "/ipam?space=sp-x");
    const del = await openDanger("Edit Space", "Delete this IP space…");
    await settle();
    expect(del.disabled).toBe(true);
    expect(del.title).toBe("Requires delete permission on IP spaces");
  });

  it("keeps it disabled for a delete grant scoped to that one space", async () => {
    spaceScoped([], ["delete"]);
    mount(<IPAMPage />, "/ipam?space=sp-x");
    const del = await openDanger("Edit Space", "Delete this IP space…");
    await settle();
    expect(del.disabled).toBe(true);
    expect(del.title).toBe("Requires delete permission on IP spaces");
  });

  it("enables it with delete over every space", async () => {
    spaceScoped(["delete"]);
    mount(<IPAMPage />, "/ipam?space=sp-x");
    const del = await openDanger("Edit Space", "Delete this IP space…");
    await settle();
    expect(del.disabled).toBe(false);
  });

  it("opens the space with Edit Space enabled", async () => {
    answers.authApi = { myPermissions: grants("ip_space", "sp-x") };
    answers.ipamApi = {
      listSpaces: () => Promise.resolve([space]),
      listBlocks: refused,
      listSubnets: refused,
    };
    mount(<IPAMPage />, "/ipam?space=sp-x");

    const edit = (await screen.findByRole("button", {
      name: "Edit Space",
    })) as HTMLButtonElement;
    await waitFor(() => expect(edit.disabled).toBe(false));
  });
});

describe("a grant scoped to one customer", () => {
  it("enables Edit on that customer's row and keeps Delete off", async () => {
    answers.authApi = { myPermissions: grants("customer", "c1") };
    answers.customersApi = {
      list: () =>
        Promise.resolve({
          items: [
            {
              id: "c1",
              name: "acme",
              account_number: null,
              status: "active",
              contact_email: null,
              contact_phone: null,
            },
          ],
          total: 1,
        }),
    };
    mount(<CustomersPage />);

    const edit = (await screen.findByTitle("Edit")) as HTMLButtonElement;
    await waitFor(() => expect(edit.disabled).toBe(false));
    const del = screen.getByTitle(
      "Requires delete permission on customers",
    ) as HTMLButtonElement;
    expect(del.disabled).toBe(true);
  });
});

describe("lists cut to a few grants (#6495)", () => {
  // `read` on one block and on one subnet elsewhere: both lists answer 200,
  // cut to those rows, so nothing says the block holds more.
  function narrowed(typeLevel: boolean) {
    blockScoped();
    answers.authApi = {
      myPermissions: () =>
        Promise.resolve({
          is_superadmin: false,
          grants: ["ip_block", "subnet"].map((resource_type) => ({
            action: "read",
            resource_type,
            resource_id: typeLevel ? null : "blk-x",
          })),
        }),
    };
    answers.ipamApi.listSubnets = () => Promise.resolve([]);
  }
  const EMPTY = "This block has no child blocks or subnets yet.";
  const NOTE = "Only the blocks and subnets you may read are listed.";

  it("does not call the block empty", async () => {
    narrowed(false);
    mount(<IPAMPage />, "/ipam?block=blk-x");

    expect(await screen.findByText(NOTE)).toBeTruthy();
    expect(screen.queryByText(EMPTY)).toBeNull();
  });

  it("calls it empty to a reader of every block and subnet", async () => {
    narrowed(true);
    mount(<IPAMPage />, "/ipam?block=blk-x");

    expect(await screen.findByText(EMPTY)).toBeTruthy();
    expect(screen.queryByText(NOTE)).toBeNull();
  });
});
