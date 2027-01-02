/**
 * @vitest-environment jsdom
 *
 * #7218 — New Subnet and Edit Subnet show and set the subnet's domain name and
 * DNS servers, and a scope's dialog says when its domain name comes from the
 * subnet.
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
import type { ReactNode } from "react";
import type { Subnet } from "@/lib/api";

type Answer = (...args: unknown[]) => unknown;
/** Per API object, the calls a test answers. Anything else stays pending. */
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

const { EditSubnetModal, CreateSubnetModal } = await import("./IPAMPage");
const { CreateScopeModal } = await import("../dhcp/CreateScopeModal");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
});

function answer(api: string, method: string, fn: Answer) {
  (answers[api] ??= {})[method] = fn;
}

/** A spy that resolves with ``value`` and records what it was sent. */
function sink(value: unknown = {}) {
  return vi.fn((..._args: unknown[]) => Promise.resolve(value));
}

function open(ui: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

async function press(name: string) {
  const button = screen.getByRole("button", { name }) as HTMLButtonElement;
  await waitFor(() => expect(button.disabled).toBe(false));
  fireEvent.click(button);
}

const subnet = {
  id: "sub-1",
  space_id: "sp-1",
  block_id: "blk-1",
  network: "10.1.0.0/24",
  name: "named",
  description: "",
  vlan_id: null,
  vxlan_id: null,
  gateway: null,
  status: "active",
  tags: {},
  custom_fields: {},
  domain_name: "floor1.example.net",
  dns_servers: ["192.0.2.53", "2001:db8::53"],
  utilization_percent: 0,
  allocated_ips: 0,
  total_ips: 254,
} as unknown as Subnet;

const domainBox = () =>
  screen.getByLabelText("Domain name") as HTMLInputElement;
const serverBox = () =>
  screen.getByLabelText(
    "DNS servers (router advertisement only)",
  ) as HTMLInputElement;

async function openTab(name: string) {
  fireEvent.click(await screen.findByRole("tab", { name }));
}

describe("a subnet's client settings (#7218)", () => {
  function openEdit() {
    const updateSubnet = sink(subnet);
    answer("ipamApi", "updateSubnet", updateSubnet);
    answer("ipamApi", "getSubnet", () => Promise.resolve(subnet));
    open(<EditSubnetModal subnet={subnet} onClose={() => {}} />);
    return updateSubnet;
  }

  it("Edit Subnet shows them and sends only a change", async () => {
    const updateSubnet = openEdit();
    await openTab("DHCP");
    expect(domainBox().value).toBe("floor1.example.net");
    expect(serverBox().value).toBe("192.0.2.53, 2001:db8::53");
    fireEvent.change(domainBox(), { target: { value: "f2.example.net" } });
    await press("Save");
    await waitFor(() => expect(updateSubnet).toHaveBeenCalledTimes(1));
    expect(updateSubnet.mock.calls[0][1]).toEqual({
      domain_name: "f2.example.net",
    });
  });

  it('Edit Subnet clears them with "" and []', async () => {
    const updateSubnet = openEdit();
    await openTab("DHCP");
    fireEvent.change(domainBox(), { target: { value: "" } });
    fireEvent.change(serverBox(), { target: { value: "" } });
    await press("Save");
    await waitFor(() => expect(updateSubnet).toHaveBeenCalledTimes(1));
    expect(updateSubnet.mock.calls[0][1]).toEqual({
      domain_name: "",
      dns_servers: [],
    });
  });

  it("New Subnet sends what was typed", async () => {
    const createSubnet = sink(subnet);
    answer("ipamApi", "createSubnet", createSubnet);
    // Create waits for the custom field definitions (#5082).
    answer("customFieldsApi", "list", () => Promise.resolve([]));
    answer("ipamApi", "listBlocks", () => Promise.resolve([]));
    answer("ipamApi", "effectiveBlockFields", () =>
      Promise.resolve({ custom_fields: {} }),
    );
    open(
      <CreateSubnetModal
        spaceId="sp-1"
        defaultBlockId="blk-1"
        defaultNetwork="10.1.0.0/24"
        onClose={() => {}}
      />,
    );
    await openTab("DHCP");
    fireEvent.change(domainBox(), { target: { value: "new.example.net" } });
    fireEvent.change(serverBox(), { target: { value: "2001:db8::53" } });
    await press("Create");
    await waitFor(() => expect(createSubnet).toHaveBeenCalledTimes(1));
    expect(createSubnet.mock.calls[0][0]).toMatchObject({
      domain_name: "new.example.net",
      dns_servers: ["2001:db8::53"],
    });
  });

  it("an existing scope's dialog names the subnet's domain name", async () => {
    answer("ipamApi", "getSubnet", () => Promise.resolve(subnet));
    const scope = {
      id: "sc-1",
      group_id: "g-1",
      subnet_id: "sub-1",
      name: "s",
      options: [],
      address_family: "ipv4",
    };
    answer("dhcpApi", "getScope", () => Promise.resolve(scope));
    answer("dhcpApi", "listOptionCodes", () => Promise.resolve([]));
    open(<CreateScopeModal scope={scope as never} onClose={() => {}} />);
    const box = await screen.findByLabelText("Domain Name (option 15)");
    await waitFor(() =>
      expect(box.getAttribute("placeholder")).toBe(
        "From the subnet: floor1.example.net",
      ),
    );
  });
});
