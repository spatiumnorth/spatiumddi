/**
 * @vitest-environment jsdom
 *
 * A bulk zone change that would share a DNS name says so first and applies on
 * the next press; a reservation refused for a taken name can be saved anyway
 * (#6229).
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

const { BulkEditAddressesModal } = await import("./IPAMPage");
const { CreateStaticAssignmentModal } =
  await import("../dhcp/CreateStaticAssignmentModal");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
});

function answer(api: string, method: string, fn: Answer) {
  (answers[api] ??= {})[method] = fn;
}

function mount(node: ReactNode) {
  const qc = new QueryClient({
    defaultOptions: {
      queries: { retry: false },
      mutations: { retry: false },
    },
  });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{node}</MemoryRouter>
    </QueryClientProvider>,
  );
}

/** The dialog with a zone change pressed once, which lists ``line``. */
async function pressApplyOnSharedName(
  line: string,
  bulkEdit: Answer,
  onDone: () => void,
) {
  answer("customFieldsApi", "list", () => Promise.resolve([]));
  answer("ipamApi", "listAddresses", () => Promise.resolve([]));
  answer("ipamApi", "getEffectiveSubnetDns", () =>
    Promise.resolve({
      dns_group_ids: ["g1"],
      dns_zone_id: "z1",
      dns_additional_zone_ids: [],
    }),
  );
  answer("dnsApi", "listZones", () =>
    Promise.resolve([
      { id: "z1", name: "z.example.", group_id: "g1", kind: "forward" },
    ]),
  );
  answer("ipamApi", "previewBulkEditAddresses", () =>
    Promise.resolve({ name_warnings: [line] }),
  );
  answer("ipamApi", "bulkEditAddresses", bulkEdit);
  mount(
    <BulkEditAddressesModal
      ipIds={["i1", "i2"]}
      subnetId="s1"
      onClose={() => {}}
      onDone={onDone}
    />,
  );
  fireEvent.click(await screen.findByLabelText("DNS Zone"));
  const apply = screen.getByRole("button", { name: "Apply to all" });
  await waitFor(() =>
    expect((apply as HTMLButtonElement).disabled).toBe(false),
  );
  fireEvent.click(apply);
}

describe("shared DNS names (#6229)", () => {
  it("bulk edit lists them and applies on the second press", async () => {
    const line = "10.0.0.2: the name a.z.example is already used by 10.0.0.1";
    const bulkEdit = vi.fn(() =>
      Promise.resolve({ updated_count: 2, skipped: [] }),
    );
    await pressApplyOnSharedName(line, bulkEdit, () => {});

    expect((await screen.findByRole("alert")).textContent).toContain(line);
    expect(bulkEdit).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Apply anyway" }));
    await waitFor(() => expect(bulkEdit).toHaveBeenCalledTimes(1));
  });

  // The edit's own warnings (#6090, #6120) still follow the question.
  it("bulk edit then shows what the edit warns about", async () => {
    const held = "10.0.0.2: a CNAME holds the name b.z.example";
    const onDone = vi.fn();
    await pressApplyOnSharedName(
      "10.0.0.2: the name a.z.example is already used by 10.0.0.1",
      () =>
        Promise.resolve({ updated_count: 2, skipped: [], warnings: [held] }),
      onDone,
    );
    await screen.findByRole("alert");
    fireEvent.click(screen.getByRole("button", { name: "Apply anyway" }));

    expect(await screen.findByText(held)).toBeTruthy();
    expect(screen.getByText("Addresses saved")).toBeTruthy();
    expect(onDone).not.toHaveBeenCalled();
  });

  it("a reservation can be saved anyway", async () => {
    answer("dhcpApi", "listPools", () => Promise.resolve([]));
    const create = vi.fn((_scope: unknown, body: unknown) =>
      (body as { force?: boolean }).force
        ? Promise.resolve({})
        : Promise.reject({
            response: {
              status: 409,
              data: {
                detail: {
                  requires_confirmation: true,
                  warnings: [{ kind: "fqdn_collision", fqdn: "a.z.example" }],
                },
              },
            },
          }),
    );
    answer("dhcpApi", "createStatic", create as Answer);
    const onClose = vi.fn();
    mount(
      <CreateStaticAssignmentModal
        scope={{ id: "sc1", subnet_id: "s1", address_family: "ipv4" } as never}
        onClose={onClose}
      />,
    );
    const field = (label: RegExp) => screen.getByLabelText(label);
    fireEvent.change(field(/MAC/i), {
      target: { value: "02:00:00:00:00:01" },
    });
    fireEvent.change(field(/IP Address/i), { target: { value: "10.0.0.9" } });
    fireEvent.change(field(/Hostname/i), { target: { value: "a" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("a.z.example");
    expect(alert.textContent).toContain("in use by another address");
    fireEvent.click(screen.getByRole("button", { name: "Save anyway" }));
    await waitFor(() => expect(onClose).toHaveBeenCalled());
    expect(create.mock.calls[1][1]).toMatchObject({ force: true });
  });
});
