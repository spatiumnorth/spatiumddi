/**
 * @vitest-environment jsdom
 *
 * #5701 — changing or clearing a git destination's CA certificate asks for the
 * token again (the API refuses the save otherwise), and says why.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { BackupTarget, BackupTargetKind } from "@/lib/api";

const list = vi.fn<() => Promise<BackupTarget[]>>();
const listKinds = vi.fn<() => Promise<BackupTargetKind[]>>();

vi.mock("@/lib/api", async (importOriginal) => {
  const real = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...real,
    backupTargetsApi: { ...real.backupTargetsApi, list, listKinds },
  };
});

const { BackupTargetsSection } = await import("./BackupTargetsSection");

afterEach(cleanup);

const f = (name: string, label: string, extra: object = {}) => ({
  name,
  label,
  type: "text",
  required: false,
  description: null,
  secret: false,
  ...extra,
});

const KINDS: BackupTargetKind[] = [
  {
    kind: "git",
    label: "Git",
    inherently_write_only: false,
    secret_alternatives: [],
    config_fields: [
      f("url", "Repository URL"),
      f("token", "Access token (HTTPS)", { type: "password", secret: true }),
      f("ca_bundle", "CA certificate", { multiline: true }),
    ],
  },
];

async function openEdit(stored: Record<string, string>) {
  list.mockResolvedValue([
    {
      id: "t-1",
      name: "g1",
      description: "",
      kind: "git",
      enabled: false,
      config: {
        url: "https://192.0.2.10/r.git",
        token: "<set>",
        ...stored,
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
  await screen.findByText("Repository URL");
  return container.ownerDocument.body;
}

const bundle = (body: HTMLElement) =>
  body.querySelector<HTMLTextAreaElement>('textarea[name="ca_bundle"]')!;
const save = () => screen.getByRole("button", { name: /^save/i });
const hint = () => screen.queryByText(/trusted CA certificate changed/);

describe("git CA certificate (#5701)", () => {
  it("an untouched form asks for nothing", async () => {
    await openEdit({});
    expect(save()).toHaveProperty("disabled", false);
    expect(hint()).toBeNull();
  });

  it("adding one asks for the token and says why", async () => {
    const body = await openEdit({});
    fireEvent.change(bundle(body), { target: { value: "PEM" } });
    expect(save()).toHaveProperty("disabled", true);
    expect(hint()).toBeTruthy();
  });

  it("clearing the stored one asks for the token", async () => {
    const body = await openEdit({ ca_bundle: "PEM" });
    expect(bundle(body).value).toBe("PEM");
    fireEvent.change(bundle(body), { target: { value: "" } });
    expect(save()).toHaveProperty("disabled", true);
    expect(hint()).toBeTruthy();
  });
});
