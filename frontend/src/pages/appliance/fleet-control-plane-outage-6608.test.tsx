/**
 * @vitest-environment jsdom
 *
 * #6608: Fleet asks before a reboot that takes the control plane away: with
 * one of three nodes lost, nobody can sign in until this one is back.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { api, type ApplianceRow } from "@/lib/api";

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

const { ApplianceDrilldownModal } = await import("./FleetTab");

const TITLE = "Rebooting node-a takes the control plane away";

function refusal(status: number, detail: unknown) {
  return Object.assign(new Error(`status code ${status}`), {
    isAxiosError: true,
    response: { status, data: { detail } },
  });
}

const outage = refusal(409, {
  code: "control_plane_outage",
  verdict: "outage",
  node: "node-a",
  nodes: 3,
  ready: 2,
  needed: 2,
  not_ready: ["node-b"],
  message:
    "node-b is not Ready, and the control plane needs both nodes that are left.",
  advice: "It is better to wait until node-b is Ready.",
  hint: "Resend with acknowledge_control_plane_outage=true to go on anyway.",
});

const schema = refusal(409, {
  code: "schema_rollback_unsafe",
  verdict: "incompatible",
  target_version: "1.0.0",
  target_head: "a",
  head_source: "bundled",
  database_revision: "b",
  message: "1.0.0 cannot run on it.",
});

const post = vi.spyOn(api, "post");

beforeEach(() => {
  // Nothing else on the page needs an answer here.
  vi.spyOn(api, "get").mockReturnValue(new Promise(() => {}));
});

afterEach(() => {
  cleanup();
  post.mockReset();
});

function openRow() {
  const row = {
    id: "ap-1",
    hostname: "node-a",
    state: "approved",
    deployment_kind: "appliance",
    assigned_roles: [],
    capabilities: {},
    current_slot: "slot_a",
    durable_default: "slot_a",
    is_trial_boot: false,
    cluster_health: {},
    kubeapi_expose_cidrs: [],
    paired_at: "2026-12-01T00:00:00Z",
    desired_appliance_version: null,
    installed_appliance_version: "1.1.1",
  } as unknown as ApplianceRow;
  render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter>
        <ApplianceDrilldownModal
          row={row}
          onClose={() => {}}
          onApprove={() => {}}
          approving={false}
          onReject={() => {}}
          onRekey={() => {}}
          onDelete={() => {}}
          onRowUpdated={() => {}}
        />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

/** Tick the dialog's checkbox, then press its button. */
async function agree(title: string | RegExp, label: string) {
  const dialog = await screen.findByRole("dialog", { name: title });
  fireEvent.click(within(dialog).getByRole("checkbox"));
  fireEvent.click(within(dialog).getByRole("button", { name: label }));
}

async function askToReboot() {
  openRow();
  fireEvent.click(screen.getByRole("button", { name: "Reboot host" }));
  await agree("Reboot appliance host?", "Reboot");
}

function askToUpgrade(version: string, button: string) {
  openRow();
  fireEvent.click(screen.getByRole("button", { name: "From external URL" }));
  fireEvent.change(screen.getByPlaceholderText(/^target version/), {
    target: { value: version },
  });
  fireEvent.change(screen.getByPlaceholderText("slot raw.xz URL"), {
    target: { value: "https://example.invalid/slot.raw.xz" },
  });
  fireEvent.click(screen.getByRole("button", { name: button }));
}

const sent = (call: number) => post.mock.calls[call]?.[1];
const alerts = () => screen.queryAllByRole("alert").map((a) => a.textContent);

describe("Fleet: a reboot that takes the control plane away (#6608)", () => {
  it("asks, and reboots once the reader has confirmed it", async () => {
    post.mockRejectedValueOnce(outage).mockResolvedValueOnce({ data: {} });
    await askToReboot();

    const dialog = await screen.findByRole("dialog", { name: TITLE });
    expect(dialog.textContent).toContain("node-b is not Ready");
    expect(dialog.textContent).toContain(
      "It is better to wait until node-b is Ready.",
    );
    // The words for a caller of the API are not for the reader of the page.
    expect(dialog.textContent).not.toContain("acknowledge_");
    // One question at a time, and a question is no error.
    expect(screen.queryByText("Reboot appliance host?")).toBeNull();
    expect(alerts()).toEqual([]);
    expect(
      within(dialog)
        .getByRole("button", { name: "Reboot anyway" })
        .hasAttribute("disabled"),
    ).toBe(true);
    expect(post).toHaveBeenCalledTimes(1);

    await agree(TITLE, "Reboot anyway");
    await waitFor(() => expect(post).toHaveBeenCalledTimes(2));
    expect(post.mock.calls[1]?.[0]).toBe("/appliance/appliances/ap-1/reboot");
    expect(sent(0)).toEqual({ acknowledge_control_plane_outage: false });
    expect(sent(1)).toEqual({ acknowledge_control_plane_outage: true });
    await waitFor(() => expect(screen.queryByText(TITLE)).toBeNull());
  });

  it("does nothing and shows no error when the reader backs out", async () => {
    post.mockRejectedValueOnce(outage);
    await askToReboot();
    const dialog = await screen.findByRole("dialog", { name: TITLE });
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(screen.queryByText(TITLE)).toBeNull());
    expect(post).toHaveBeenCalledTimes(1);
    expect(alerts()).toEqual([]);
  });

  it("stays open while the answer is on its way, and says why it failed", async () => {
    let fail: (err: unknown) => void = () => {};
    post
      .mockRejectedValueOnce(outage)
      .mockReturnValueOnce(new Promise((_ok, no) => (fail = no)));
    await askToReboot();
    await agree(TITLE, "Reboot anyway");
    await waitFor(() => expect(post).toHaveBeenCalledTimes(2));
    const dialog = screen.getByRole("dialog", { name: TITLE });
    expect(within(dialog).getByRole("checkbox")).toHaveProperty(
      "disabled",
      true,
    );
    fail(refusal(503, "The database is not reachable."));
    expect((await within(dialog).findByRole("alert")).textContent).toBe(
      "The database is not reachable.",
    );
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(alerts()).toEqual([]));
  });

  it("asks before the upgrade that needs the reboot, with the same target", async () => {
    post.mockRejectedValueOnce(outage).mockResolvedValueOnce({ data: {} });
    askToUpgrade("9.9.9", "Schedule OS upgrade");
    await agree(TITLE, "Schedule anyway");
    await waitFor(() => expect(post).toHaveBeenCalledTimes(2));
    const target = {
      desired_appliance_version: "9.9.9",
      desired_slot_image_url: "https://example.invalid/slot.raw.xz",
      acknowledge_schema_rollback: false,
    };
    expect(sent(0)).toEqual({
      ...target,
      acknowledge_control_plane_outage: false,
    });
    expect(sent(1)).toEqual({
      ...target,
      acknowledge_control_plane_outage: true,
    });
    await waitFor(() => expect(screen.queryByText(TITLE)).toBeNull());
  });

  it("keeps the first answer when there are two questions", async () => {
    post
      .mockRejectedValueOnce(schema)
      .mockRejectedValueOnce(outage)
      .mockResolvedValueOnce({ data: {} });
    askToUpgrade("1.0.0", "Schedule rollback");
    await agree(/cannot run on this database/, "Proceed anyway");
    await agree(TITLE, "Schedule anyway");
    await waitFor(() => expect(post).toHaveBeenCalledTimes(3));
    expect(sent(2)).toMatchObject({
      acknowledge_schema_rollback: true,
      acknowledge_control_plane_outage: true,
    });
  });

  it("shows every other refusal as the error it is", async () => {
    post.mockRejectedValueOnce(
      refusal(409, "Cannot reboot appliance in state 'revoked'."),
    );
    await askToReboot();
    await waitFor(() =>
      expect(alerts()).toContain("Cannot reboot appliance in state 'revoked'."),
    );
    expect(screen.queryByText(TITLE)).toBeNull();
  });
});
