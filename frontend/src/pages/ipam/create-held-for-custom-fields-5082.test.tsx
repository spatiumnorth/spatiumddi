/**
 * @vitest-environment jsdom
 *
 * New Subnet / New IP Block hold Create until their custom-field reads
 * answer: the request sends the fields' defaults, so an early press stored a
 * default over the value the block chain gives (#5082).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { CustomField } from "@/lib/api";

type Answer = (...args: unknown[]) => unknown;
const answers: Record<string, Record<string, Answer>> = {};
function answer(api: string, method: string, fn: Answer) {
  (answers[api] ??= {})[method] = fn;
}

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

const { AddAddressModal, CreateSubnetModal, CreateBlockModal } =
  await import("./IPAMPage");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
});

function mount(ui: React.ReactNode) {
  const c = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: 30_000 } },
  });
  render(
    <QueryClientProvider client={c}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("Create held until custom fields answer (#5082)", () => {
  it("New Subnet", async () => {
    let release!: (v: unknown[]) => void;
    answer(
      "customFieldsApi",
      "list",
      () => new Promise((r) => (release = r as (v: unknown[]) => void)),
    );
    answer("ipamApi", "listBlocks", async () => []);
    answer("ipamApi", "effectiveBlockFields", async () => ({
      custom_fields: {},
    }));
    mount(
      <CreateSubnetModal
        spaceId="sp-1"
        defaultBlockId="b-1"
        defaultNetwork="10.5.0.0/24"
        onClose={() => {}}
      />,
    );
    const btn = await screen.findByRole("button", { name: "Create" });
    expect((btn as HTMLButtonElement).disabled).toBe(true);
    release([]);
    await waitFor(() =>
      expect((btn as HTMLButtonElement).disabled).toBe(false),
    );
  });

  it("New IP Block", async () => {
    let release!: (v: unknown[]) => void;
    answer(
      "customFieldsApi",
      "list",
      () => new Promise((r) => (release = r as (v: unknown[]) => void)),
    );
    answer("ipamApi", "listBlocks", async () => []);
    mount(<CreateBlockModal spaceId="sp-1" onClose={() => {}} />);
    await userEvent.type(
      await screen.findByPlaceholderText(/10\.0\.0\.0\/8/),
      "10.9.0.0/16",
    );
    const btn = screen.getByRole("button", { name: "Create Block" });
    expect((btn as HTMLButtonElement).disabled).toBe(true);
    release([]);
    await waitFor(() =>
      expect((btn as HTMLButtonElement).disabled).toBe(false),
    );
  });
});

function cf(
  over: Partial<CustomField> & Pick<CustomField, "name">,
): CustomField {
  return {
    id: `cf-${over.name}`,
    label: over.name,
    resource_type: "subnet",
    field_type: "text",
    options: null,
    is_required: false,
    is_searchable: false,
    default_value: null,
    display_order: 0,
    description: "",
    ...over,
  };
}

function button(name: string) {
  return screen.getByRole("button", { name }) as HTMLButtonElement;
}

/** A read the test answers later, and the function that answers it. */
function held() {
  let release!: (v: unknown) => void;
  const fn = () => new Promise((r) => (release = r));
  return { fn, release: (v: unknown) => release(v) };
}

describe("what Create sends once the reads answer (#5082)", () => {
  it("New Subnet waits for the block's values and leaves the field to inherit", async () => {
    answer("customFieldsApi", "list", async () => [
      cf({ name: "cost_centre", default_value: "unassigned" }),
    ]);
    answer("ipamApi", "listBlocks", async () => []);
    const block = held();
    answer("ipamApi", "effectiveBlockFields", block.fn);
    const createSubnet = vi.fn(async () => ({ id: "sub-new" }));
    answer("ipamApi", "createSubnet", createSubnet);
    mount(
      <CreateSubnetModal
        spaceId="sp-1"
        defaultBlockId="b-1"
        defaultNetwork="198.51.100.0/26"
        onClose={() => {}}
      />,
    );
    await waitFor(() =>
      expect(button("Create").title).toMatch(/custom fields to load/),
    );
    expect(button("Create").disabled).toBe(true);
    block.release({ custom_fields: { cost_centre: "team-a" } });
    await waitFor(() => expect(button("Create").disabled).toBe(false));
    expect(button("Create").title).toBe("");
    fireEvent.click(button("Create"));
    await waitFor(() => expect(createSubnet).toHaveBeenCalledTimes(1));
    const body = (createSubnet.mock.calls[0] as unknown[])[0] as {
      custom_fields: Record<string, unknown>;
    };
    expect(body.custom_fields).not.toHaveProperty("cost_centre");
  });

  it("New IP Block waits for the parent's values and leaves the field to inherit", async () => {
    answer("customFieldsApi", "list", async () => [
      cf({
        name: "cost_centre",
        resource_type: "ip_block",
        default_value: "unassigned",
      }),
    ]);
    answer("ipamApi", "listBlocks", async () => []);
    const parent = held();
    answer("ipamApi", "effectiveBlockFields", parent.fn);
    const createBlock = vi.fn(async () => ({ id: "blk-new" }));
    answer("ipamApi", "createBlock", createBlock);
    mount(
      <CreateBlockModal
        spaceId="sp-1"
        defaultParentBlockId="b-1"
        onClose={() => {}}
      />,
    );
    fireEvent.change(await screen.findByPlaceholderText(/10\.0\.0\.0\/8/), {
      target: { value: "198.51.100.128/26" },
    });
    await waitFor(() =>
      expect(button("Create Block").title).toMatch(/custom fields to load/),
    );
    expect(button("Create Block").disabled).toBe(true);
    parent.release({ custom_fields: { cost_centre: "team-a" } });
    await waitFor(() => expect(button("Create Block").disabled).toBe(false));
    fireEvent.click(button("Create Block"));
    await waitFor(() => expect(createBlock).toHaveBeenCalledTimes(1));
    const body = (createBlock.mock.calls[0] as unknown[])[0] as {
      custom_fields: Record<string, unknown>;
    };
    expect(body.custom_fields).not.toHaveProperty("cost_centre");
  });

  it("a failed block read says so, allows Create, and sends no default", async () => {
    answer("customFieldsApi", "list", async () => [
      cf({ name: "cost_centre", default_value: "unassigned" }),
    ]);
    answer("ipamApi", "listBlocks", async () => []);
    answer("ipamApi", "effectiveBlockFields", () =>
      Promise.reject(new Error("500")),
    );
    const createSubnet = vi.fn(async () => ({ id: "sub-new" }));
    answer("ipamApi", "createSubnet", createSubnet);
    mount(
      <CreateSubnetModal
        spaceId="sp-1"
        defaultBlockId="b-1"
        defaultNetwork="198.51.100.0/26"
        onClose={() => {}}
      />,
    );
    expect((await screen.findByRole("alert")).textContent ?? "").toMatch(
      /could not be loaded/,
    );
    expect(screen.getByRole("button", { name: "Retry" })).toBeTruthy();
    await waitFor(() => expect(button("Create").disabled).toBe(false));
    fireEvent.click(button("Create"));
    await waitFor(() => expect(createSubnet).toHaveBeenCalledTimes(1));
    const body = (createSubnet.mock.calls[0] as unknown[])[0] as {
      custom_fields: Record<string, unknown>;
    };
    expect(body.custom_fields).not.toHaveProperty("cost_centre");
  });

  it("Allocate IP waits for the definitions re-read and sends the default it read", async () => {
    const defs = held();
    answer("customFieldsApi", "list", defs.fn);
    answer("ipamApi", "getEffectiveSubnetDns", async () => ({
      dns_group_ids: [],
      dns_zone_id: null,
    }));
    answer("ipamApi", "previewNextIp", async () => ({
      address: "10.0.0.2",
      strategy: "sequential",
    }));
    const nextAddress = vi.fn(async () => ({
      id: "ip-new",
      address: "10.0.0.2",
    }));
    answer("ipamApi", "nextAddress", nextAddress);
    mount(<AddAddressModal subnetId="sub-1" onClose={() => {}} />);
    fireEvent.change(await screen.findByPlaceholderText("Required"), {
      target: { value: "web01" },
    });
    await waitFor(() =>
      expect(button("Allocate").title).toMatch(/custom fields to load/),
    );
    expect(button("Allocate").disabled).toBe(true);
    defs.release([
      cf({
        name: "owner",
        resource_type: "ip_address",
        default_value: "second-default",
      }),
    ]);
    await waitFor(() => expect(button("Allocate").disabled).toBe(false));
    fireEvent.click(button("Allocate"));
    await waitFor(() => expect(nextAddress).toHaveBeenCalledTimes(1));
    expect((nextAddress.mock.calls[0] as unknown[])[1]).toMatchObject({
      custom_fields: { owner: "second-default" },
    });
  });
});
