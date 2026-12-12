/**
 * @vitest-environment jsdom
 *
 * Changing an Azure Blob destination's storage account name asks for its
 * stored account key again, as moving a host does (#5151); moving to account
 * keys from a stored connection string does not ask for the connection
 * string the save takes away.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { BackupTarget, BackupTargetKind } from "@/lib/api";

const list = vi.fn<() => Promise<BackupTarget[]>>();
const listKinds = vi.fn<() => Promise<BackupTargetKind[]>>();
const update = vi.fn();

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    formatApiError: actual.formatApiError,
    backupTargetsApi: { list, listKinds, update },
  };
});
vi.mock("./BackupSectionsPicker", () => ({ BackupSectionsPicker: () => null }));

const { BackupTargetsSection } = await import("./BackupTargetsSection");

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

const f = (name: string, label: string, secret = false) => ({
  name,
  label,
  type: secret ? "password" : "text",
  required: false,
  description: null,
  secret,
});

const KINDS: BackupTargetKind[] = [
  {
    kind: "azure_blob",
    label: "Azure Blob Storage",
    inherently_write_only: false,
    secret_alternatives: [["account_key"], ["connection_string"]],
    config_fields: [
      f("account_name", "Storage account name"),
      f("container", "Container"),
      f("account_key", "Account key", true),
      f("connection_string", "Connection string", true),
    ],
  },
];

async function openEdit(config: Record<string, unknown>) {
  list.mockResolvedValue([
    {
      id: "t-1",
      name: "az1",
      description: "",
      kind: "azure_blob",
      enabled: false,
      config: { container: "c", ...config },
      passphrase_set: true,
      passphrase_hint: "",
      schedule_cron: null,
      retention_keep_last_n: null,
      retention_keep_days: null,
      write_only: false,
      last_run_status: "never",
    } as unknown as BackupTarget,
  ]);
  listKinds.mockResolvedValue(KINDS);
  const { container } = render(
    <QueryClientProvider client={new QueryClient()}>
      <BackupTargetsSection />
    </QueryClientProvider>,
  );
  fireEvent.click(await screen.findByTitle("Edit"));
  await screen.findByText("Storage account name");
  return container;
}

function input(container: HTMLElement, label: string): HTMLInputElement {
  const span = Array.from(container.querySelectorAll("span")).find((s) =>
    s.textContent?.startsWith(label),
  );
  return span!.closest("label")!.querySelector("input")!;
}

const save = () => screen.getByRole("button", { name: /^save/i });

describe("Azure Blob storage account name (#5151)", () => {
  it("a new account name asks for the stored account key again", async () => {
    const c = await openEdit({
      account_name: "acctone",
      account_key: "<set>",
      connection_string: "",
    });
    expect(save()).toHaveProperty("disabled", false);
    fireEvent.change(input(c, "Storage account name"), {
      target: { value: "accttwo" },
    });
    expect(input(c, "Account key").placeholder).toBe(
      "re-enter for the new address",
    );
    expect(
      screen.getByText("Re-enter the credential for the new address."),
    ).toBeTruthy();
    expect(save()).toHaveProperty("disabled", true);
    fireEvent.change(input(c, "Account key"), { target: { value: "k2" } });
    expect(save()).toHaveProperty("disabled", false);
  });

  it("moving from a connection string to an account key does not ask for the connection string", async () => {
    const c = await openEdit({
      account_name: "",
      account_key: "",
      connection_string: "<set>",
    });
    fireEvent.change(input(c, "Storage account name"), {
      target: { value: "accttwo" },
    });
    // The account name moved, so the stored connection string is asked for
    // until another auth mode is entered.
    expect(save()).toHaveProperty("disabled", true);
    fireEvent.change(input(c, "Account key"), { target: { value: "k2" } });
    expect(input(c, "Connection string").placeholder).not.toMatch(/re-enter/);
    expect(save()).toHaveProperty("disabled", false);
  });
});
