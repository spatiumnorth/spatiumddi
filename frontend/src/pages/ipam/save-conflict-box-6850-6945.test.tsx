/**
 * @vitest-environment jsdom
 *
 * The conflict box of Edit address: it names a taken reverse name (#6850) and
 * is gone once the address is saved (#6945).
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
import type { IPAddress } from "@/lib/api";

type Answer = (...args: unknown[]) => unknown;
const answers: Record<string, Record<string, Answer>> = {};

// Anything a test does not answer stays pending.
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
  useFeatureModules: () => ({
    modules: [],
    ready: true,
    isLoading: false,
    isError: false,
    refetch: () => {},
    enabled: () => true,
  }),
}));

const { EditAddressModal } = await import("./IPAMPage");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
  sessionStorage.clear();
});

const ROW = {
  id: "a",
  subnet_id: "sub-1",
  address: "10.1.0.5",
  status: "allocated",
  role: null,
  hostname: "desk",
  fqdn: null,
  description: "",
  mac_address: "02:00:00:00:00:01",
  tags: {},
  custom_fields: {},
  created_at: "2026-10-22T00:00:00Z",
  modified_at: "2026-10-22T00:00:00Z",
};

const conflict = (warning: object) =>
  Promise.reject({
    response: {
      status: 409,
      data: {
        detail: { warnings: [warning], requires_confirmation: true },
      },
    },
  });

async function save(updateAddress: Answer) {
  answers.authApi = {
    myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
  };
  answers.ipamApi = {
    getAddress: () => Promise.resolve(ROW),
    updateAddress,
  };
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <EditAddressModal
          address={ROW as unknown as IPAddress}
          onClose={() => {}}
        />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  const button = await screen.findByRole("button", { name: "Save" });
  await waitFor(() =>
    expect((button as HTMLButtonElement).disabled).toBe(false),
  );
  // Nothing is sent for a save that changes nothing.
  fireEvent.change(screen.getByDisplayValue("desk"), {
    target: { value: "desk2" },
  });
  fireEvent.click(button);
}

describe("Edit address conflict box", () => {
  it("names the reverse name, its zone and what it points at (#6850)", async () => {
    await save(() =>
      conflict({
        kind: "ptr_collision",
        zone: "0.1.10.in-addr.arpa.",
        ptr_name: "5",
        existing_value: "printer.example.com.",
      }),
    );
    const box = await screen.findByRole("alert");
    expect(box.textContent).toContain(
      "Reverse name 5.0.1.10.in-addr.arpa. in zone 0.1.10.in-addr.arpa. already points to printer.example.com.",
    );
    expect(box.textContent).not.toContain("MAC");
  });

  it("does not draw an unknown kind as a MAC conflict (#6850)", async () => {
    await save(() => conflict({ kind: "something_new" }));
    const box = await screen.findByRole("alert");
    expect(box.textContent).toContain("Another conflict: something_new");
    expect(box.textContent).not.toContain("MAC");
  });

  it("is gone when the address is saved without its reservation (#6945)", async () => {
    await save((_id, data) =>
      (data as { force?: boolean }).force
        ? Promise.resolve({
            ...ROW,
            dhcp_static_warning: "A conflicting reservation exists.",
            dhcp_static_changed: false,
          })
        : conflict({
            kind: "mac_collision",
            mac_address: ROW.mac_address,
            existing_ip: "10.1.0.6",
            existing_hostname: null,
            existing_subnet: "10.1.0.0/24",
          }),
    );
    fireEvent.click(await screen.findByRole("button", { name: "Save anyway" }));
    expect(await screen.findByText(/Address saved, but/)).toBeTruthy();
    expect(screen.queryByText(/save anyway, or cancel/)).toBeNull();
    expect(screen.getByRole("button", { name: "Save" })).toBeTruthy();
  });
});
