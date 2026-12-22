/**
 * @vitest-environment jsdom
 *
 * A save that also changed the other of an address / DHCP reservation pair
 * says so before its dialog closes (#6120).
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

const { AddressImportModal } = await import("./ImportExportModals");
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

const NOTE = "The DHCP reservation for 10.0.0.20 was removed.";

function show(ui: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

async function bulkEdit(warnings: string[], onDone: () => void) {
  answer("customFieldsApi", "list", () => Promise.resolve([]));
  answer("ipamApi", "getEffectiveSubnetDns", () =>
    Promise.resolve({
      dns_group_ids: [],
      dns_zone_id: null,
      dns_additional_zone_ids: [],
    }),
  );
  answer("ipamApi", "bulkEditAddresses", () =>
    Promise.resolve({ updated_count: 1, skipped: [], warnings }),
  );
  show(
    <BulkEditAddressesModal
      ipIds={["i1"]}
      subnetId="s1"
      onClose={() => {}}
      onDone={onDone}
    />,
  );
  fireEvent.click(await screen.findByLabelText("Description"));
  fireEvent.change(screen.getByPlaceholderText(/description/i), {
    target: { value: "x" },
  });
  const apply = screen.getByRole("button", { name: "Apply to all" });
  await waitFor(() =>
    expect((apply as HTMLButtonElement).disabled).toBe(false),
  );
  fireEvent.click(apply);
}

async function saveReservation(warnings: string[], onClose: () => void) {
  answer("dhcpApi", "listPools", () => Promise.resolve([]));
  answer("dhcpApi", "createStatic", () =>
    Promise.resolve({ id: "st1", warnings }),
  );
  show(
    <CreateStaticAssignmentModal
      scope={{ id: "sc1", subnet_id: "s1", address_family: "ipv4" } as never}
      onClose={onClose}
    />,
  );
  const [mac, ip] = await screen.findAllByRole("textbox");
  fireEvent.change(mac, { target: { value: "aa:bb:cc:dd:ee:20" } });
  fireEvent.change(ip, { target: { value: "10.0.0.20" } });
  fireEvent.submit(mac.closest("form")!);
}

describe("what a save changed on the other side (#6120)", () => {
  it("lists every sentence after an address import", async () => {
    answer("ipamIoApi", "previewAddresses", () =>
      Promise.resolve({
        summary: { creates: 0, updates: 2, conflicts: 0, errors: 0 },
        creates: [],
        updates: [],
        conflicts: [],
        errors: [],
      }),
    );
    const other = "The DHCP reservation for 10.0.0.21 was removed.";
    answer("ipamIoApi", "commitAddresses", () =>
      Promise.resolve({
        subnet_id: "s1",
        created: 0,
        updated: 2,
        skipped: 0,
        dns_synced: 0,
        errors: [],
        dhcp_warnings: [NOTE, other],
      }),
    );
    show(
      <AddressImportModal
        subnet={{ id: "s1", network: "10.0.0.0/24" } as never}
        onClose={() => {}}
        onCommitted={() => {}}
      />,
    );
    fireEvent.change(document.querySelector('input[type="file"]')!, {
      target: { files: [new File(["address\n"], "a.csv")] },
    });
    fireEvent.click(screen.getByRole("button", { name: "Preview" }));
    const commit = await screen.findByRole("button", {
      name: "Commit import",
    });
    await waitFor(() =>
      expect((commit as HTMLButtonElement).disabled).toBe(false),
    );
    fireEvent.click(commit);
    expect(await screen.findByText(NOTE)).toBeTruthy();
    expect(screen.getByText(other)).toBeTruthy();
  });

  it("is shown after a bulk edit, which closes on OK", async () => {
    const onDone = vi.fn();
    await bulkEdit([NOTE], onDone);
    expect(await screen.findByText(NOTE)).toBeTruthy();
    expect(onDone).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "OK" }));
    expect(onDone).toHaveBeenCalled();
  });

  it("is not mentioned when a bulk edit changed nothing else", async () => {
    const onDone = vi.fn();
    await bulkEdit([], onDone);
    await waitFor(() => expect(onDone).toHaveBeenCalled());
  });

  it("is shown after a reservation save", async () => {
    const onClose = vi.fn();
    await saveReservation([NOTE], onClose);
    expect(await screen.findByText(NOTE)).toBeTruthy();
    expect(onClose).not.toHaveBeenCalled();
  });

  it("is not mentioned when a reservation save changed nothing else", async () => {
    const onClose = vi.fn();
    await saveReservation([], onClose);
    await waitFor(() => expect(onClose).toHaveBeenCalled());
  });
});
