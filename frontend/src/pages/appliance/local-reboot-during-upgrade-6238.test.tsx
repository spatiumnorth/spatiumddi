/**
 * @vitest-environment jsdom
 *
 * #6238: the node's own "Reboot now" question says that an OS upgrade runs.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import {
  applianceApi,
  applianceSystemApi,
  versionApi,
  type ApplianceInfo,
  type ApplianceSystemInfo,
} from "@/lib/api";
import { ClusterOverview } from "./ClusterOverview";
import { MaintenanceTab } from "./MaintenanceTab";

vi.mock("@/hooks/useApplianceAdmin", () => ({
  useApplianceAdminGate: () => ({}),
  useCanReadApplianceLogs: () => false,
}));

vi.mock("./clusterShared", async () => ({
  ...(await vi.importActual<object>("./clusterShared")),
  useClusterHealthStream: () => ({
    snapshot: {
      available: true,
      nodes: [],
      workloads: [],
      pods_by_phase: {},
      top_pods_cpu: [],
      top_pods_mem: [],
    },
    history: [],
    connected: true,
  }),
}));

const BASE = {
  reboot_scheduled: false,
  reboot_in_progress: false,
  reboot_available: true,
  maintenance_mode: false,
} as ApplianceSystemInfo;

const RUNNING =
  /An OS upgrade is running on this node\. Rebooting now stops it/;
const UNREAD = /Could not read whether an OS upgrade is running/;

let info: () => Promise<ApplianceSystemInfo>;
const reboot = vi.fn(async () => ({ scheduled: true, grace_seconds: 10 }));

beforeEach(() => {
  vi.spyOn(applianceSystemApi, "info").mockImplementation(() => info());
  vi.spyOn(applianceSystemApi, "reboot").mockImplementation(reboot);
});
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  reboot.mockClear();
});

async function ask() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <MaintenanceTab />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  const button = await screen.findByRole("button", { name: "Reboot now" });
  await vi.waitFor(() => expect(button.hasAttribute("disabled")).toBe(false));
  fireEvent.click(button);
  return screen.getByRole("dialog");
}

function confirm(dialog: HTMLElement) {
  fireEvent.click(within(dialog).getByRole("button", { name: "Reboot now" }));
}

describe("rebooting this node while it upgrades (#6238)", () => {
  it("says so, in a live region, and still reboots", async () => {
    info = async () => ({ ...BASE, upgrade_running: true });
    const dialog = await ask();
    const text = await within(dialog).findByText(RUNNING);
    expect(within(dialog).getByRole("status").contains(text)).toBe(true);
    confirm(dialog);
    await vi.waitFor(() => expect(reboot).toHaveBeenCalledOnce());
  });

  it("says nothing when none runs", async () => {
    info = async () => ({ ...BASE, upgrade_running: false });
    const dialog = await ask();
    await vi.waitFor(() =>
      expect(within(dialog).getByRole("status").textContent).toBe(""),
    );
  });

  it.each([null, undefined])(
    "says it could not be read (%s)",
    async (upgrade_running) => {
      info = async () => ({ ...BASE, upgrade_running });
      const dialog = await ask();
      expect(await within(dialog).findByText(UNREAD)).toBeTruthy();
    },
  );

  it("does not trust an earlier answer once the read fails", async () => {
    let fail = false;
    info = async () => {
      if (fail) throw new Error("gone");
      fail = true;
      return { ...BASE, upgrade_running: false };
    };
    const dialog = await ask();
    expect(await within(dialog).findByText(UNREAD)).toBeTruthy();
    confirm(dialog);
    await vi.waitFor(() => expect(reboot).toHaveBeenCalledOnce());
  });

  it("shows an upgrade that starts while the question is open", async () => {
    let running = false;
    info = async () => ({ ...BASE, upgrade_running: running });
    const dialog = await ask();
    await vi.waitFor(() =>
      expect(within(dialog).getByRole("status").textContent).toBe(""),
    );
    running = true;
    expect(
      await within(dialog).findByText(RUNNING, {}, { timeout: 6_000 }),
    ).toBeTruthy();
  }, 10_000);
});

async function askInClusterView() {
  vi.spyOn(applianceApi, "getInfo").mockResolvedValue({
    self_appliance: { deployment_kind: "appliance", role_health: {} },
  } as unknown as ApplianceInfo);
  vi.spyOn(versionApi, "get").mockImplementation(() => new Promise(() => {}));
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <ClusterOverview />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  const button = screen.getByRole("button", { name: "Reboot host" });
  await vi.waitFor(() => expect(button.hasAttribute("disabled")).toBe(false));
  fireEvent.click(button);
  return screen.getByRole("dialog");
}

describe("Cluster view: Reboot host while it upgrades (#6238)", () => {
  it("says so", async () => {
    info = async () => ({ ...BASE, upgrade_running: true });
    const dialog = await askInClusterView();
    expect(await within(dialog).findByText(RUNNING)).toBeTruthy();
  });

  it("does not speak for a node on a multi-node control plane", async () => {
    let reads = 0;
    info = async () => {
      reads += 1;
      return { ...BASE, reboot_available: false, upgrade_running: true };
    };
    const dialog = await askInClusterView();
    await vi.waitFor(() => expect(reads).toBe(1));
    await vi.waitFor(() =>
      expect(within(dialog).getByRole("status").textContent).toBe(""),
    );
  });
});
