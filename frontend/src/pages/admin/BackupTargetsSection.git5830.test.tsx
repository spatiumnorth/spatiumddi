/**
 * @vitest-environment jsdom
 *
 * A git destination moved between an HTTPS and an SSH URL is not held for the
 * other kind's stored secret, which the save drops (#5830).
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
    kind: "git",
    label: "Git",
    inherently_write_only: false,
    secret_alternatives: [],
    unused_secrets_by_url_kind: [
      { url_kind: "https", secrets: ["ssh_private_key"] },
      { url_kind: "ssh", secrets: ["token"] },
    ],
    config_fields: [
      f("url", "Repository URL"),
      f("token", "Access token (HTTPS)", true),
      f("ssh_private_key", "Deploy key (SSH, PEM)", true),
      f("known_hosts", "known_hosts content"),
    ],
  },
];

async function openEdit(url: string, stored: Record<string, string>) {
  list.mockResolvedValue([
    {
      id: "t-1",
      name: "g1",
      description: "",
      kind: "git",
      enabled: false,
      config: { url, ...stored },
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
  await screen.findByText("Repository URL");
  return container;
}

function input(container: HTMLElement, label: string): HTMLInputElement {
  const span = Array.from(container.querySelectorAll("span")).find((s) =>
    s.textContent?.startsWith(label),
  );
  return span!.closest("label")!.querySelector("input")!;
}

const save = () => screen.getByRole("button", { name: /^save/i });

describe("git secret unused by the URL kind (#5830)", () => {
  it("HTTPS to SSH does not ask for the stored token", async () => {
    const c = await openEdit("https://192.0.2.10/r.git", { token: "<set>" });
    fireEvent.change(input(c, "Repository URL"), {
      target: { value: "git@192.0.2.10:r.git" },
    });
    // Not held for the token, but held for the deploy key SSH needs.
    expect(save()).toHaveProperty("disabled", true);
    fireEvent.change(input(c, "Deploy key"), { target: { value: "KEY" } });
    expect(save()).toHaveProperty("disabled", false);
  });

  it("SSH to HTTPS does not ask for the stored deploy key", async () => {
    const c = await openEdit("git@192.0.2.10:r.git", {
      ssh_private_key: "<set>",
    });
    fireEvent.change(input(c, "Repository URL"), {
      target: { value: "https://192.0.2.10/r.git" },
    });
    // Not held for the deploy key, but held for the token HTTPS needs.
    expect(save()).toHaveProperty("disabled", true);
    fireEvent.change(input(c, "Access token"), { target: { value: "T" } });
    expect(save()).toHaveProperty("disabled", false);
  });

  it("an unrecognised URL asks as before", async () => {
    const c = await openEdit("https://192.0.2.10/r.git", { token: "<set>" });
    fireEvent.change(input(c, "Repository URL"), {
      target: { value: "http://192.0.2.10/r.git" },
    });
    expect(save()).toHaveProperty("disabled", true);
  });

  it("a moved HTTPS URL still asks for the token", async () => {
    const c = await openEdit("https://192.0.2.10/r.git", { token: "<set>" });
    fireEvent.change(input(c, "Repository URL"), {
      target: { value: "https://192.0.2.11/r.git" },
    });
    expect(save()).toHaveProperty("disabled", true);
  });
});
