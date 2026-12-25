/**
 * @vitest-environment jsdom
 *
 * #6434: a number box holding text that is no number is refused in the dialog
 * with a sentence, never sent as blank; an empty box still is.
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

const createGroup = vi.fn();
const createDevice = vi.fn();
const putInterfaces = vi.fn();

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    multicastApi: {
      ...actual.multicastApi,
      listDomains: () => Promise.resolve([]),
      create: createGroup,
    },
    customersApi: {
      ...actual.customersApi,
      list: () => Promise.resolve({ items: [] }),
    },
    applianceApi: {
      ...actual.applianceApi,
      getNetworkInterfaces: () =>
        Promise.resolve({
          reported: true,
          revert_seconds: 120,
          apply_state: null,
          apply_error: null,
          interfaces: [],
          nics: [
            {
              name: "ens19",
              kind: "ethernet",
              state: "up",
              mtu: 1500,
              mac: null,
              addresses: [],
              master: null,
              managed: false,
              protected_reason: null,
            },
          ],
        }),
      putNetworkInterfaces: putInterfaces,
    },
  };
});
vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return {
    ...actual,
    usePermissions: () => ({
      can: () => true,
      isSuperadmin: true,
      isLoading: false,
    }),
  };
});

const { ApplianceNetworkInterfacesSection } =
  await import("@/pages/appliance/NetworkInterfacesSection");

function mount(ui: React.ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>);
}

beforeEach(() => {
  createGroup.mockReset();
  createDevice.mockReset();
  putInterfaces.mockReset().mockResolvedValue({});
});
afterEach(cleanup);

async function addInterface(mtu: string) {
  mount(<ApplianceNetworkInterfacesSection applianceId="a1" />);
  fireEvent.click(await screen.findByText("Add interface…"));
  fireEvent.change(screen.getByLabelText("MTU"), { target: { value: mtu } });
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
}

describe("#6434 Add network interface MTU", () => {
  it("refuses 9k and sends nothing", async () => {
    await addInterface("9k");
    expect(
      await screen.findByText("MTU must be a whole number from 576 to 9216."),
    ).toBeTruthy();
    expect(putInterfaces).not.toHaveBeenCalled();
  });

  it("still sends an empty box as no MTU", async () => {
    await addInterface("");
    await waitFor(() => expect(putInterfaces).toHaveBeenCalled());
    expect(putInterfaces.mock.calls[0][1][0].mtu).toBeNull();
  });
});
