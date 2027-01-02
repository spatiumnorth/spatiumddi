/**
 * @vitest-environment jsdom
 *
 * #7259: a superadmin is warned while stored secrets cannot be read.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { SecretsHealth } from "@/lib/api";

const perms = { isSuperadmin: true };
vi.mock("@/hooks/usePermissions", () => ({ usePermissions: () => perms }));

const calls = vi.hoisted(() => ({ get: vi.fn(), check: vi.fn() }));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    diagnosticsApi: {
      ...actual.diagnosticsApi,
      secretsHealth: calls.get,
      checkSecretsHealth: calls.check,
    },
  };
});

const { UnreadableSecretsBanner, UnreadableSecretsUpgradeNotice } =
  await import("./UnreadableSecretsBanner");

const base: SecretsHealth = {
  state: "ok",
  checked_at: "2026-12-30T10:00:00Z",
  affected: 0,
  items: [],
  appliance_ca: false,
  truncated: [],
};

const affected: SecretsHealth = {
  ...base,
  state: "affected",
  affected: 1,
  items: [
    {
      kind: "Proxmox connection",
      name: "pve",
      field: "token secret",
      remedy: "Edit it and enter the value again.",
      appliance_ca: false,
    },
  ],
};

function mount(node: React.ReactNode) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  render(<QueryClientProvider client={qc}>{node}</QueryClientProvider>);
}

beforeEach(() => {
  perms.isSuperadmin = true;
  calls.get.mockReset();
  calls.check.mockReset();
});
afterEach(cleanup);

describe("UnreadableSecretsBanner", () => {
  it("names what is affected and clears on Check again", async () => {
    calls.get.mockResolvedValue(affected);
    calls.check.mockResolvedValue(base);
    mount(<UnreadableSecretsBanner />);
    fireEvent.click(await screen.findByText("See details"));
    expect(
      screen.getByText("Proxmox connection pve: token secret"),
    ).toBeTruthy();
    expect(screen.queryByText("Regenerate appliance CA…")).toBeNull();
    expect(screen.queryByText("Dismiss")).toBeNull();
    fireEvent.click(screen.getByText("Check again"));
    await screen.findByText("Every value checked can be read.");
    expect(screen.queryByText("See details")).toBeNull();
  });

  it("offers to regenerate an unreadable appliance CA", async () => {
    calls.get.mockResolvedValue({ ...affected, appliance_ca: true });
    mount(<UnreadableSecretsBanner />);
    await screen.findByText(/including the appliance CA key/);
    fireEvent.click(screen.getByText("See details"));
    expect(screen.getByText("Regenerate appliance CA…")).toBeTruthy();
  });

  it("does not read a check that could not run as fine", async () => {
    calls.get.mockResolvedValue({
      ...base,
      state: "failed",
      checked_at: null,
    });
    mount(<UnreadableSecretsBanner />);
    await screen.findByText(/Could not check whether/);
  });

  it("says when the check was partial", async () => {
    calls.get.mockResolvedValue({
      ...affected,
      truncated: ["network_device.community_encrypted"],
    });
    mount(<UnreadableSecretsBanner />);
    fireEvent.click(await screen.findByText("See details"));
    expect(screen.getByText(/Not everything was checked/)).toBeTruthy();
  });

  it("shows nothing when all is readable", async () => {
    calls.get.mockResolvedValue(base);
    mount(
      <>
        <UnreadableSecretsBanner />
        <UnreadableSecretsUpgradeNotice />
      </>,
    );
    await waitFor(() => expect(calls.get).toHaveBeenCalled());
    expect(screen.queryByRole("status")).toBeNull();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("never asks for anyone but a superadmin", async () => {
    perms.isSuperadmin = false;
    mount(<UnreadableSecretsBanner />);
    await Promise.resolve();
    expect(calls.get).not.toHaveBeenCalled();
    expect(screen.queryByRole("status")).toBeNull();
  });

  it("warns beside an upgrade button, louder for the CA", async () => {
    calls.get.mockResolvedValue({ ...affected, appliance_ca: true });
    mount(<UnreadableSecretsUpgradeNotice />);
    await screen.findByText(/Regenerate the appliance CA before upgrading/);
  });

  it("offers no list when the last finished check found nothing", async () => {
    calls.get.mockResolvedValue({ ...base, state: "failed" });
    mount(
      <>
        <UnreadableSecretsBanner />
        <UnreadableSecretsUpgradeNotice />
      </>,
    );
    await screen.findByText(/Check again before upgrading/);
    expect(screen.queryByText(/Repair them/)).toBeNull();
    fireEvent.click(screen.getByText("See details"));
    expect(screen.getByText(/found nothing unreadable/)).toBeTruthy();
    expect(screen.queryByText(/the list below/)).toBeNull();
  });
});
