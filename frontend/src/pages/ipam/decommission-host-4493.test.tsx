/**
 * @vitest-environment jsdom
 *
 * Decommission host (#4493): the dialog lists a host's footprint with
 * checkboxes, sends only the ticked rows (and the rows that ride along with a
 * ticked address) with the versions it was shown, and says inside the open
 * confirm why a commit was refused.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

import { ipamApi, type HostFootprintItem, type IPAddress } from "@/lib/api";
import { DecommissionHostModal } from "./DecommissionHostModal";
import { selectedItems } from "./decommission-selection";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const item = (over: Partial<HostFootprintItem>): HostFootprintItem => ({
  kind: "dns_record",
  id: "r1",
  label: "www.example.test CNAME",
  detail: "web.example.test",
  relation: "CNAME pointing at the host",
  version: "v1",
  implicit_with: null,
  selectable: true,
  refusal: null,
  refusal_kind: null,
  recoverable: true,
  context: {},
  default_selected: true,
  warning: null,
  ...over,
});

const ITEMS = [
  item({
    kind: "ip_address",
    id: "a1",
    label: "10.0.0.5",
    relation: "selected address",
  }),
  item({
    id: "own",
    label: "web.example.test A",
    implicit_with: "a1",
    selectable: false,
  }),
  item({ id: "r1" }),
  item({
    id: "cn",
    label: "alias.example.test CNAME",
    default_selected: false,
    warning: "A CNAME that points at this host.",
  }),
  item({
    kind: "ip_address",
    id: "a3",
    label: "10.0.0.7",
    relation: "same MAC",
    default_selected: false,
    warning:
      "Found through a shared MAC or name; it may belong to another host.",
  }),
  item({
    kind: "dhcp_mac_block",
    id: "b1",
    label: "aa:bb:cc:dd:ee:ff",
    recoverable: false,
  }),
  item({
    kind: "ip_address",
    id: "a2",
    label: "10.0.0.6",
    selectable: false,
    refusal: "Mirrors a dynamic DHCP lease",
    refusal_kind: "locked",
  }),
];

function show() {
  vi.spyOn(ipamApi, "hostFootprint").mockResolvedValue({
    items: ITEMS,
    truncated: false,
    note: null,
  });
  render(
    <QueryClientProvider client={new QueryClient()}>
      <DecommissionHostModal
        address={
          { id: "a1", address: "10.0.0.5", hostname: "web" } as IPAddress
        }
        onClose={() => {}}
      />
    </QueryClientProvider>,
  );
}

describe("selectedItems", () => {
  it("sends a ticked address with the rows it takes along", () => {
    const sent = selectedItems(ITEMS, new Set(["a1", "b1"])).map((i) => i.id);
    expect(sent).toEqual(["a1", "own", "b1"]);
  });
  it("drops the rows of an unticked address", () => {
    const sent = selectedItems(ITEMS, new Set(["r1"])).map((i) => i.id);
    expect(sent).toEqual(["r1"]);
  });
});

describe("DecommissionHostModal", () => {
  it("ticks what can be removed and disables what cannot", async () => {
    show();
    const cname = await screen.findByLabelText(
      "DNS record www.example.test CNAME",
    );
    expect((cname as HTMLInputElement).checked).toBe(true);
    const locked = screen.getByLabelText("IP address 10.0.0.6");
    expect((locked as HTMLInputElement).disabled).toBe(true);
    expect((locked as HTMLInputElement).checked).toBe(false);
    expect(screen.getByText(/Mirrors a dynamic DHCP lease/)).toBeTruthy();
    expect(screen.getByText(/Removed with it/)).toBeTruthy();
  });

  it("starts rows found by expansion or pointing at the host unticked, with the warning", async () => {
    show();
    const alias = await screen.findByLabelText(
      "DNS record alias.example.test CNAME",
    );
    expect((alias as HTMLInputElement).checked).toBe(false);
    expect((alias as HTMLInputElement).disabled).toBe(false);
    const other = screen.getByLabelText("IP address 10.0.0.7");
    expect((other as HTMLInputElement).checked).toBe(false);
    expect(screen.getByText(/may belong to another host/)).toBeTruthy();
    expect(screen.getByText(/points at this host/)).toBeTruthy();
  });

  it("commits only the ticked rows and shows a refusal inside the confirm", async () => {
    show();
    const commit = vi.spyOn(ipamApi, "decommissionHost").mockRejectedValue({
      isAxiosError: true,
      response: { status: 409, data: { detail: "Preview is out of date" } },
    });
    fireEvent.click(
      await screen.findByLabelText("MAC block aa:bb:cc:dd:ee:ff"),
    );
    fireEvent.click(
      screen.getByRole("button", { name: /Decommission 2 rows/ }),
    );
    const confirm = await screen.findAllByRole("dialog");
    const top = confirm[confirm.length - 1];
    fireEvent.click(within(top).getByRole("button", { name: "Decommission" }));
    await waitFor(() => expect(commit).toHaveBeenCalled());
    expect(commit.mock.calls[0][1]).toEqual([
      { kind: "ip_address", id: "a1", version: "v1" },
      { kind: "dns_record", id: "own", version: "v1" },
      { kind: "dns_record", id: "r1", version: "v1" },
    ]);
    const alert = await within(top).findByRole("alert");
    expect(alert.textContent).toContain("Preview is out of date");
  });

  it("reports each row's outcome after a commit", async () => {
    show();
    vi.spyOn(ipamApi, "decommissionHost").mockResolvedValue({
      correlation_id: "req-1",
      deleted: 1,
      failed: 1,
      results: [
        {
          kind: "dns_record",
          id: "r1",
          label: "www.example.test CNAME",
          status: "failed",
          detail: "provider refused",
        },
        {
          kind: "dhcp_mac_block",
          id: "b1",
          label: "aa:bb:cc:dd:ee:ff",
          status: "deleted",
          detail: "",
        },
      ],
    });
    fireEvent.click(
      await screen.findByRole("button", { name: /Decommission 3/ }),
    );
    const dialogs = await screen.findAllByRole("dialog");
    fireEvent.click(
      within(dialogs[dialogs.length - 1]).getByRole("button", {
        name: "Decommission",
      }),
    );
    expect(await screen.findByText(/1 removed, 1 failed/)).toBeTruthy();
    expect(screen.getByText(/provider refused/)).toBeTruthy();
    expect(screen.getByText("req-1")).toBeTruthy();
  });
});
