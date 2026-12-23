/**
 * @vitest-environment jsdom
 *
 * #6152: a long commit is followed to its end. The page asks for a background
 * commit, shows how far it is instead of an error, and finds a run it did not
 * start.
 */
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { InternalAxiosRequestConfig } from "axios";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  api,
  type DHCPImportCommitResult,
  type DHCPImportRun,
} from "@/lib/api";
import { CommitResultPanel, DHCPImportPage } from "./DHCPImportPage";

const GROUP_ID = "11111111-1111-4111-8111-111111111111";
const CIDR = "10.0.0.0/24";

const result: DHCPImportCommitResult = {
  target_group_id: GROUP_ID,
  scopes: [
    {
      subnet_cidr: CIDR,
      action_taken: "overwrote",
      scope_id: "s2",
      subnet_id: "n1",
      subnet_created: false,
      pools_created: 1,
      reservations_created: 2,
      error: null,
      pools_removed: 1,
      reservations_removed: 3,
      addresses_removed: ["10.0.0.12"],
    },
  ],
  client_classes_created: 0,
  warnings: [],
  total_scopes_created: 0,
  total_scopes_overwrote: 1,
  total_scopes_skipped: 0,
  total_scopes_failed: 0,
  total_subnets_created: 0,
  total_pools_created: 1,
  total_reservations_created: 2,
};

const running: DHCPImportRun = {
  run_id: "r1",
  status: "running",
  source: "kea",
  target_group_id: GROUP_ID,
  requested_by: "Another Admin",
  created_at: "2026-12-22T10:00:00+00:00",
  finished_at: null,
  scopes_total: 1,
  scopes_done: 0,
  current_scope: CIDR,
  reservations_total: 5000,
  reservations_done: 1200,
  error: null,
  result: null,
};

let sent: InternalAxiosRequestConfig[] = [];
let run: DHCPImportRun;
let listed: DHCPImportRun[];
let apiDown: boolean;
const originalAdapter = api.defaults.adapter;

beforeEach(() => {
  sent = [];
  run = running;
  listed = [];
  apiDown = false;
  api.defaults.adapter = (config) => {
    const url = config.url ?? "";
    sent.push(config);
    if (apiDown && url.startsWith("/dhcp/import/runs"))
      return Promise.reject(new Error("Bad gateway"));
    let data: unknown = [];
    let status = 200;
    if (url.endsWith("/auth/me/permissions"))
      data = { is_superadmin: true, grants: [] };
    else if (url === "/dhcp/server-groups")
      data = [{ id: GROUP_ID, name: "default" }];
    else if (url === "/dhcp/import/runs") data = listed;
    else if (url === "/dhcp/import/runs/r1") data = run;
    else if (url.endsWith("/preview"))
      data = {
        source: "kea",
        scopes: [],
        client_classes: [],
        conflicts: [],
        warnings: [],
        unsupported: [],
        total_pools: 0,
        total_reservations: 0,
        address_family_histogram: {},
      };
    else if (url.endsWith("/commit")) {
      data = running;
      status = 202;
      listed = [running];
    }
    return Promise.resolve({
      data,
      status,
      statusText: "",
      headers: {},
      config,
    });
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = originalAdapter;
  vi.useRealTimers();
});

function renderPage() {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <DHCPImportPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

async function previewAndCommit() {
  await screen.findByRole("option", { name: "default" });
  fireEvent.change(screen.getByLabelText("Target DHCP server group"), {
    target: { value: GROUP_ID },
  });
  fireEvent.change(document.querySelector("#dhcpimport-file")!, {
    target: { files: [new File(["{}"], "kea.conf")] },
  });
  const preview = screen.getByRole("button", { name: /preview import/i });
  await waitFor(() => expect(preview.hasAttribute("disabled")).toBe(false));
  fireEvent.click(preview);
  fireEvent.click(
    await screen.findByRole("button", { name: /commit import/i }),
  );
}

describe("a long DHCP import (#6152)", () => {
  it("commits in the background and follows the run to its result", async () => {
    renderPage();
    await previewAndCommit();

    const bar = await screen.findAllByRole("progressbar");
    expect(bar[0].getAttribute("value")).toBe("1200");
    const commit = sent.find((c) => c.url?.endsWith("/commit"))!;
    expect(JSON.parse(commit.data as string).background).toBe(true);
    expect(screen.queryByRole("button", { name: /commit import/i })).toBeNull();
    expect(screen.queryByRole("alert")).toBeNull();

    run = { ...running, status: "succeeded", result };
    await screen.findByText("Import complete", undefined, { timeout: 5000 });
  }, 15000);

  it("shows a run another admin started, and how it ended", async () => {
    listed = [
      {
        ...running,
        status: "failed",
        finished_at: "2026-12-22T10:05:00+00:00",
        error: "the api stopped before this import finished",
      },
    ];
    run = listed[0];
    renderPage();

    await screen.findByText(/Another Admin/);
    fireEvent.click(screen.getByRole("button", { name: "Show" }));

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("the api stopped before");
  });

  it("keeps reading a run with no end time, whose end may still come", async () => {
    // What a lapsed claim reads as: failed, but never finished.
    listed = [{ ...running, status: "failed", error: "the api stopped" }];
    run = listed[0];
    renderPage();
    await screen.findByText(/Another Admin/);
    fireEvent.click(screen.getByRole("button", { name: "Show" }));
    await screen.findByRole("alert");

    run = {
      ...running,
      status: "succeeded",
      finished_at: "2026-12-22T10:05:00+00:00",
      result,
    };
    await screen.findByText("Import complete", undefined, { timeout: 5000 });
  }, 15000);

  it("keeps the followed run on screen while the api is away", async () => {
    listed = [running];
    renderPage();
    await screen.findByText(/Another Admin/);
    fireEvent.click(screen.getByRole("button", { name: "Show" }));
    await screen.findByRole("progressbar");

    apiDown = true;

    await screen.findByText(/Cannot read the progress/, undefined, {
      timeout: 6000,
    });
    expect(screen.getByText(/Another Admin/)).toBeTruthy();
    expect(screen.getByRole("progressbar")).toBeTruthy();
  }, 15000);

  it("says what an Overwrite deleted", () => {
    render(<CommitResultPanel result={result} onReset={vi.fn()} />);
    expect(screen.getByText(/^Deleted 1 pool/).textContent).toBe(
      "Deleted 1 pool, 3 reservations and 1 IP address: 10.0.0.12",
    );
  });
});
