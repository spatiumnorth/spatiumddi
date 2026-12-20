/**
 * @vitest-environment jsdom
 *
 * Edit Device Policy keeps a DHCP option or a device class another client
 * changed while the dialog was open, when the Save changed a different one
 * (#5388). The API stores the map and the list as sent, so the dialog re-reads
 * the policy at Save and applies only the operator's own changes.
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

const base = {
  id: "p1",
  group_id: "g1",
  name: "phones",
  description: "",
  enabled: true,
  class_name: "spatium-dp-phones",
  device_classes: ["class a", "class c"],
  options: { "domain-name": "first.example.test", "ntp-servers": "192.0.2.10" },
  lease_time: null,
  match_override: null,
  include_ambiguous: false,
  priority: 0,
  created_at: "",
  modified_at: "",
};
// Each list call answers the next entry (the last one repeats): the first is
// the dialog's read at open, the second the re-read at Save.
let reads: unknown[][] = [];
const listDevicePolicies = vi.fn(() => {
  const r = reads.length > 1 ? reads.shift()! : reads[0];
  return Promise.resolve(r);
});
const updateDevicePolicy = vi.fn(() => Promise.resolve({}));

vi.mock("@/lib/api", () => ({
  authApi: { myPermissions: () => Promise.resolve({}) },
  dhcpApi: {
    listDeviceObservations: () =>
      Promise.resolve({ total_devices: 0, classes: [] }),
    listDevicePolicies: () => listDevicePolicies(),
    updateDevicePolicy: (...a: unknown[]) =>
      (updateDevicePolicy as (...x: unknown[]) => unknown)(...a),
  },
}));

import { DevicePolicyModal } from "./DevicePoliciesTab";
import type { DHCPDevicePolicy } from "@/lib/api";

async function open(stored: unknown[]) {
  reads = [[base], stored];
  const onClose = vi.fn();
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <DevicePolicyModal
        groupId="g1"
        policy={base as unknown as DHCPDevicePolicy}
        onClose={onClose}
      />
    </QueryClientProvider>,
  );
  await screen.findByLabelText("Name");
  return onClose;
}
const setOptions = (o: Record<string, string>) =>
  fireEvent.change(screen.getByLabelText("Options (JSON)"), {
    target: { value: JSON.stringify(o) },
  });
const save = () =>
  fireEvent.click(screen.getByRole("button", { name: /save/i }));

beforeEach(() => {
  updateDevicePolicy.mockClear();
});
afterEach(cleanup);

describe("Edit Device Policy stale Save (#5388)", () => {
  it("keeps an option another client changed when the Save changed another", async () => {
    await open([
      {
        ...base,
        options: {
          "domain-name": "second.example.test",
          "ntp-servers": "192.0.2.10",
        },
      },
    ]);
    setOptions({
      "domain-name": "first.example.test",
      "ntp-servers": "192.0.2.20",
    });
    save();
    await waitFor(() => expect(updateDevicePolicy).toHaveBeenCalled());
    expect(updateDevicePolicy).toHaveBeenCalledWith("p1", {
      options: {
        "domain-name": "second.example.test",
        "ntp-servers": "192.0.2.20",
      },
    });
  });

  it("keeps a device class another client added when the Save unticked another", async () => {
    await open([
      { ...base, device_classes: ["class a", "class b", "class c"] },
    ]);
    fireEvent.click(screen.getByLabelText(/class c/));
    save();
    await waitFor(() => expect(updateDevicePolicy).toHaveBeenCalled());
    expect(updateDevicePolicy).toHaveBeenCalledWith("p1", {
      device_classes: ["class a", "class b"],
    });
  });

  it("refuses with words an option both sides changed", async () => {
    await open([
      {
        ...base,
        options: {
          "domain-name": "second.example.test",
          "ntp-servers": "192.0.2.10",
        },
      },
    ]);
    setOptions({
      "domain-name": "mine.example.test",
      "ntp-servers": "192.0.2.10",
    });
    save();
    expect(
      await screen.findByText(/domain-name was changed by someone else/),
    ).toBeTruthy();
    expect(updateDevicePolicy).not.toHaveBeenCalled();
  });

  it("sends no options when the stored ones already match the operator's", async () => {
    await open([
      { ...base, options: { ...base.options, "ntp-servers": "192.0.2.20" } },
    ]);
    setOptions({
      "domain-name": "first.example.test",
      "ntp-servers": "192.0.2.20",
    });
    save();
    await waitFor(() => expect(listDevicePolicies).toHaveBeenCalledTimes(2));
    expect(updateDevicePolicy).not.toHaveBeenCalled();
  });

  it("shows the API's reason when the policy is gone at Save", async () => {
    await open([]);
    updateDevicePolicy.mockRejectedValueOnce({
      response: { data: { detail: "Device policy not found" } },
    });
    setOptions({
      "domain-name": "first.example.test",
      "ntp-servers": "192.0.2.20",
    });
    save();
    expect(await screen.findByText(/Device policy not found/)).toBeTruthy();
  });
});
