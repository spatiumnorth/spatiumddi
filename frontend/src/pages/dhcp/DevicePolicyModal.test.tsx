/**
 * @vitest-environment jsdom
 *
 * The Device Policy dialog (#1991, #1992, #1994): a lease time that is not a
 * whole number of seconds is refused rather than sent as null ("inherit"); the
 * Device classes hint does not claim a manual-match policy matches nothing;
 * and every visible label names its control.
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

const STORED_POLICY = {
  id: "p1",
  group_id: "g1",
  name: "phones",
  description: "",
  enabled: true,
  class_name: "spatium-dp-phones",
  device_classes: [],
  options: {},
  lease_time: 86400,
  match_override: null,
  include_ambiguous: false,
  priority: 0,
  created_at: "",
  modified_at: "",
};
const createDevicePolicy = vi.fn(() => Promise.resolve({}));
const updateDevicePolicy = vi.fn(() => Promise.resolve({}));

vi.mock("@/lib/api", () => ({
  authApi: { myPermissions: () => Promise.resolve({}) },
  dhcpApi: {
    listDeviceObservations: () =>
      Promise.resolve({ total_devices: 0, classes: [] }),
    createDevicePolicy: (...a: unknown[]) =>
      (createDevicePolicy as (...x: unknown[]) => unknown)(...a),
    updateDevicePolicy: (...a: unknown[]) =>
      (updateDevicePolicy as (...x: unknown[]) => unknown)(...a),
    // The edit dialog reads the policy fresh on open (#3379).
    listDevicePolicies: () => Promise.resolve([STORED_POLICY]),
  },
}));

import { DevicePolicyModal } from "./DevicePoliciesTab";
import type { DHCPDevicePolicy } from "@/lib/api";

function open(policy?: DHCPDevicePolicy) {
  const onClose = vi.fn();
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <DevicePolicyModal groupId="g1" policy={policy} onClose={onClose} />
    </QueryClientProvider>,
  );
  return onClose;
}

afterEach(() => {
  cleanup();
  createDevicePolicy.mockClear();
  updateDevicePolicy.mockClear();
});

describe("DevicePolicyModal", () => {
  it("refuses a lease of 10m instead of sending null", async () => {
    const onClose = open();
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "p" } });
    fireEvent.change(screen.getByLabelText("Lease time (seconds)"), {
      target: { value: "10m" },
    });
    fireEvent.click(screen.getByRole("button", { name: /create/i }));
    expect((await screen.findByRole("alert")).textContent).toMatch(
      /whole number of seconds/,
    );
    expect(createDevicePolicy).not.toHaveBeenCalled();
    expect(onClose).not.toHaveBeenCalled();
  });

  it("sends an integer lease as that number", async () => {
    open();
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "p" } });
    fireEvent.change(screen.getByLabelText("Lease time (seconds)"), {
      target: { value: "600" },
    });
    fireEvent.click(screen.getByRole("button", { name: /create/i }));
    await waitFor(() => expect(createDevicePolicy).toHaveBeenCalledTimes(1));
    const calls = createDevicePolicy.mock.calls as unknown as [
      string,
      { lease_time: number | null },
    ][];
    expect(calls[0][1].lease_time).toBe(600);
  });

  it("trims whitespace and leading zeros from a lease", async () => {
    open();
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "p" } });
    fireEvent.change(screen.getByLabelText("Lease time (seconds)"), {
      target: { value: " 0600 " },
    });
    fireEvent.click(screen.getByRole("button", { name: /create/i }));
    await waitFor(() => expect(createDevicePolicy).toHaveBeenCalledTimes(1));
    const calls = createDevicePolicy.mock.calls as unknown as [
      string,
      { lease_time: number | null },
    ][];
    expect(calls[0][1].lease_time).toBe(600);
  });

  it("keeps an existing lease on edit without sending it", async () => {
    open(STORED_POLICY);
    expect(
      (
        (await screen.findByLabelText(
          "Lease time (seconds)",
        )) as HTMLInputElement
      ).value,
    ).toBe("86400");
    fireEvent.change(screen.getByLabelText("Name"), {
      target: { value: "phones2" },
    });
    fireEvent.click(screen.getByRole("button", { name: /save/i }));
    await waitFor(() => expect(updateDevicePolicy).toHaveBeenCalledTimes(1));
    // Only the changed field goes (#3379): the untouched lease is not
    // re-sent, so it cannot overwrite a newer one.
    expect(updateDevicePolicy).toHaveBeenCalledWith("p1", {
      name: "phones2",
    });
  });

  it("sends null for a genuinely blank lease", async () => {
    open();
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "p" } });
    fireEvent.click(screen.getByRole("button", { name: /create/i }));
    await waitFor(() => expect(createDevicePolicy).toHaveBeenCalledTimes(1));
    const calls = createDevicePolicy.mock.calls as unknown as [
      string,
      { lease_time: number | null },
    ][];
    expect(calls[0][1].lease_time).toBeNull();
  });

  it("says where passive fingerprinting is turned on (#5656)", async () => {
    open();
    await screen.findByText(/No fingerprints collected yet/);
    expect(screen.getByText(/DHCP_FINGERPRINT_ENABLED=1/)).toBeTruthy();
    fireEvent.change(screen.getByLabelText(/Manual match expression/), {
      target: { value: "option[60].hex == 'test'" },
    });
    expect(screen.getByText(/DHCP_FINGERPRINT_ENABLED=1/)).toBeTruthy();
  });

  it("does not say a manual-match policy matches nothing", async () => {
    open();
    await screen.findByText(/No fingerprints collected yet/);
    expect(screen.getByText(/will match nothing/)).toBeTruthy();
    fireEvent.change(screen.getByLabelText(/Manual match expression/), {
      target: { value: "option[60].hex == 'test'" },
    });
    expect(screen.queryByText(/will match nothing/)).toBeNull();
    expect(screen.getByText(/applies regardless/)).toBeTruthy();
  });

  const priorityBox = () =>
    screen.getByLabelText("Priority") as HTMLInputElement;
  const create = () => {
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "p" } });
    fireEvent.click(screen.getByRole("button", { name: /create/i }));
  };
  const sentPriority = async () => {
    await waitFor(() => expect(createDevicePolicy).toHaveBeenCalledTimes(1));
    const calls = createDevicePolicy.mock.calls as unknown as [
      string,
      { priority: number },
    ][];
    return calls[0][1].priority;
  };

  it("starts a new policy at priority 100 and sends it (#6569)", async () => {
    open();
    expect(priorityBox().value).toBe("100");
    expect(
      screen.getByText(/the lower number wins, then the name/),
    ).toBeTruthy();
    create();
    expect(await sentPriority()).toBe(100);
  });

  it.each(["0", "-5", "200", "2147483647"])(
    "sends a priority of %s as that number (#6569)",
    async (text) => {
      open();
      fireEvent.change(priorityBox(), { target: { value: text } });
      create();
      expect(await sentPriority()).toBe(Number(text));
    },
  );

  // "abc" reads as "" in a number input, the same as an empty box.
  it.each(["", "abc", "1.5", "1e3", "2147483648", "-2147483649"])(
    "refuses a priority of %j (#6569)",
    async (text) => {
      const onClose = open();
      fireEvent.change(priorityBox(), { target: { value: text } });
      create();
      expect((await screen.findByRole("alert")).textContent).toMatch(
        /Priority must be a whole number/,
      );
      expect(createDevicePolicy).not.toHaveBeenCalled();
      expect(onClose).not.toHaveBeenCalled();
    },
  );

  it("keeps a stored priority on an edit that does not touch it (#6569)", async () => {
    // 0 is a real priority, not a blank to be replaced by the default.
    open(STORED_POLICY);
    expect(
      ((await screen.findByLabelText("Priority")) as HTMLInputElement).value,
    ).toBe("0");
    fireEvent.change(screen.getByLabelText("Name"), {
      target: { value: "phones2" },
    });
    fireEvent.click(screen.getByRole("button", { name: /save/i }));
    await waitFor(() => expect(updateDevicePolicy).toHaveBeenCalledTimes(1));
    expect(updateDevicePolicy).toHaveBeenCalledWith("p1", { name: "phones2" });
  });

  it("sends a changed priority on edit (#6569)", async () => {
    open(STORED_POLICY);
    fireEvent.change(await screen.findByLabelText("Priority"), {
      target: { value: "50" },
    });
    fireEvent.click(screen.getByRole("button", { name: /save/i }));
    await waitFor(() => expect(updateDevicePolicy).toHaveBeenCalledTimes(1));
    expect(updateDevicePolicy).toHaveBeenCalledWith("p1", { priority: 50 });
  });

  it("names every control by its visible label", () => {
    open();
    for (const l of [
      "Name",
      "Description",
      "Priority",
      "Device classes",
      "Lease time (seconds)",
      "Options (JSON)",
      "Manual match expression (optional)",
    ])
      expect(screen.getAllByLabelText(l)).toHaveLength(1);
  });
});
