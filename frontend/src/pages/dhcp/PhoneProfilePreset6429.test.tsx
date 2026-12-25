/**
 * @vitest-environment jsdom
 *
 * #6429: Enter in the vendor preset's address box takes the preset; it does
 * not save the profile without the option 43 shown.
 * #6430: the option 60 match goes with the preset's bytes unless the operator
 * typed it.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent, { type UserEvent } from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const created = vi.fn();

vi.mock("@/hooks/usePermissions", async (original) => ({
  ...(await original<object>()),
  usePermissions: () => ({ can: () => true }),
}));

vi.mock("@/lib/api", () => {
  const preset = (id: string, vendor: string, match: string | null) => ({
    id,
    vendor,
    product: "p",
    description: "d",
    option_code: 43,
    min_controllers: 1,
    max_controllers: 1,
    controller_label: "Controller",
    vendor_class_match: match,
    vendor_class_note: "n",
    source: "s",
  });
  return {
    formatApiError: (e: unknown) => String(e),
    ipamApi: { listSubnets: () => Promise.resolve([]) },
    dhcpApi: {
      listPhoneProfiles: () => Promise.resolve([]),
      listVoipVendors: () =>
        Promise.resolve([
          { vendor: "Aastra", match_hint: "AastraIPPhone", options: [] },
        ]),
      listScopesByGroup: () => Promise.resolve([]),
      createPhoneProfile: (_g: string, body: unknown) => {
        created(body);
        return Promise.resolve(body);
      },
      listVendorPresets: () =>
        Promise.resolve([
          preset("unifi", "Ubiquiti", "ubnt"),
          preset("cisco", "Cisco", null),
        ]),
      encodeVendorPreset: (id: string) =>
        Promise.resolve({
          preset_id: id,
          option_code: 43,
          value: id === "unifi" ? "0104aa" : "f104bb",
          byte_length: 3,
          vendor_class_match: id === "unifi" ? "ubnt" : null,
        }),
    },
  };
});

const { PhoneProfilesTab } = await import("./PhoneProfilesTab");

beforeEach(() => created.mockClear());
afterEach(cleanup);

async function openNew(): Promise<UserEvent> {
  const user = userEvent.setup();
  render(
    <QueryClientProvider client={new QueryClient()}>
      <PhoneProfilesTab groupId="g1" />
    </QueryClientProvider>,
  );
  await user.click(
    (await screen.findAllByRole("button", { name: /New Phone Profile/ }))[0],
  );
  await user.type(await screen.findByPlaceholderText(/Polycom Voice/), "aps");
  return user;
}

async function typeAddress(user: UserEvent, id: string) {
  await user.click(screen.getByText(/Add vendor preset/));
  await screen.findByRole("option", { name: /Cisco/ });
  const selects = screen.getAllByRole("combobox");
  await user.selectOptions(selects[selects.length - 1], id);
  await user.type(screen.getByLabelText("Controller 1"), "10.0.0.5");
  await waitFor(() => expect(screen.getByTestId("preset-hex")).toBeTruthy());
}

async function takePreset(user: UserEvent, id: string) {
  await typeAddress(user, id);
  await user.click(screen.getByText("Use this value"));
}

const match = () => screen.getByPlaceholderText("Polycom") as HTMLInputElement;

async function save(user: UserEvent) {
  await user.click(screen.getByRole("button", { name: /^(Save|Create)/ }));
  await waitFor(() => expect(created).toHaveBeenCalledTimes(1));
  return created.mock.calls[0][0];
}

describe("vendor preset in a phone profile", () => {
  it("takes the preset on Enter and saves nothing yet", async () => {
    const user = await openNew();
    await typeAddress(user, "unifi");
    await user.keyboard("{Enter}");

    expect(created).not.toHaveBeenCalled();
    expect(screen.queryByTestId("preset-hex")).toBeNull();
    expect((await save(user)).option_set).toEqual([
      { code: 43, name: "vendor-encapsulated-options", value: "0104aa" },
    ]);
  });

  it("clears the first preset's match when the second documents none", async () => {
    const user = await openNew();
    await takePreset(user, "unifi");
    expect(match().value).toBe("ubnt");
    await takePreset(user, "cisco");

    expect(match().value).toBe("");
    const body = await save(user);
    expect(body.vendor_class_match).toBeNull();
    expect(body.vendor).toBe("Cisco");
  });

  it("replaces a curated vendor's match with the preset's", async () => {
    const user = await openNew();
    await screen.findByRole("option", { name: "Aastra" });
    await user.selectOptions(screen.getByRole("combobox"), "Aastra");
    expect(match().value).toBe("AastraIPPhone");
    await takePreset(user, "unifi");

    expect(match().value).toBe("ubnt");
  });

  it("keeps a typed match and says that it did", async () => {
    const user = await openNew();
    await user.type(match(), "Cisco AP");
    await takePreset(user, "unifi");

    expect(match().value).toBe("Cisco AP");
    expect(screen.getByRole("status").textContent).toContain(
      'Option 60 match is still "Cisco AP"',
    );
  });
});
