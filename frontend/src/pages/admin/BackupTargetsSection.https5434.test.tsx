/**
 * @vitest-environment jsdom
 *
 * An HTTPS PUT destination moved to a new URL with Authentication "none" is
 * not held for the credential the save drops (#5434).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { BackupTarget, BackupTargetKind } from "@/lib/api";

const list = vi.fn<() => Promise<BackupTarget[]>>();
const listKinds = vi.fn<() => Promise<BackupTargetKind[]>>();

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    formatApiError: actual.formatApiError,
    backupTargetsApi: { list, listKinds, update: vi.fn() },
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
    kind: "https_put",
    label: "HTTPS PUT",
    inherently_write_only: false,
    secret_alternatives: [],
    unused_secrets_when: [
      {
        field: "auth",
        default: "none",
        value: "none",
        secrets: ["credential"],
      },
    ],
    config_fields: [
      f("url", "Receiver URL"),
      f("auth", "Authentication"),
      f("credential", "Token / password / header value", true),
      f("verify_tls", "Verify TLS certificate"),
    ],
  },
];

async function openEdit() {
  list.mockResolvedValue([
    {
      id: "t-1",
      name: "h1",
      description: "",
      kind: "https_put",
      enabled: false,
      config: {
        url: "https://192.0.2.10/a.zip",
        auth: "bearer",
        credential: "<set>",
        verify_tls: "true",
      },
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
  await screen.findByText("Receiver URL");
  return container;
}

function input(container: HTMLElement, label: string): HTMLInputElement {
  const span = Array.from(container.querySelectorAll("span")).find((s) =>
    s.textContent?.startsWith(label),
  );
  return span!.closest("label")!.querySelector("input")!;
}

const save = () => screen.getByRole("button", { name: /^save/i });

describe("HTTPS PUT credential under auth none (#5434)", () => {
  it("a moved URL asks for the credential while auth is bearer, not under none", async () => {
    const c = await openEdit();
    fireEvent.change(input(c, "Receiver URL"), {
      target: { value: "https://192.0.2.11/a.zip" },
    });
    expect(save()).toHaveProperty("disabled", true);
    fireEvent.change(input(c, "Authentication"), { target: { value: "none" } });
    expect(save()).toHaveProperty("disabled", false);
    expect(
      screen.queryByText("Re-enter the credential for the new address."),
    ).toBeNull();
  });

  it("a weaker transport asks for the credential while auth is bearer, not under none", async () => {
    const c = await openEdit();
    fireEvent.change(input(c, "Verify TLS certificate"), {
      target: { value: "false" },
    });
    expect(save()).toHaveProperty("disabled", true);
    fireEvent.change(input(c, "Authentication"), { target: { value: "none" } });
    expect(save()).toHaveProperty("disabled", false);
  });

  it("a blank Authentication reads as the default none", async () => {
    const c = await openEdit();
    fireEvent.change(input(c, "Receiver URL"), {
      target: { value: "https://192.0.2.11/a.zip" },
    });
    fireEvent.change(input(c, "Authentication"), { target: { value: "" } });
    expect(save()).toHaveProperty("disabled", false);
  });
});
