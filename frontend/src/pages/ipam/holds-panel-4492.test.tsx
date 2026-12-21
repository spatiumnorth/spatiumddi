/**
 * @vitest-environment jsdom
 *
 * Holds panel on the block view (#4492): lists the block's active holds and
 * drives create / edit / convert / release through the holds API.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { IPBlock, SubnetHold } from "@/lib/api";

const api = vi.hoisted(() => ({
  list: vi.fn(),
  create: vi.fn(),
  update: vi.fn(),
  release: vi.fn(),
  convert: vi.fn(),
}));
const perm = vi.hoisted(() => ({ write: true }));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return { ...actual, subnetHoldsApi: api };
});
vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return {
    ...actual,
    usePermissions: () => ({ can: () => perm.write }),
  };
});

const { HoldsPanel } = await import("./HoldsPanel");

const block = {
  id: "b1",
  space_id: "s1",
  network: "10.0.0.0/16",
} as unknown as IPBlock;

function hold(over: Partial<SubnetHold> = {}): SubnetHold {
  return {
    id: "h1",
    space_id: "s1",
    block_id: "b1",
    network: "10.0.8.0/22",
    reason: "Project Falcon",
    status: "active",
    expires_at: null,
    expired: false,
    owner_user_id: null,
    owner_group_id: null,
    customer_id: null,
    converted_subnet_id: null,
    created_at: "",
    modified_at: "",
    ...over,
  };
}

function mount() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <HoldsPanel block={block} />
    </QueryClientProvider>,
  );
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  perm.write = true;
});

describe("HoldsPanel", () => {
  it("lists only this block's holds and flags an expired one", async () => {
    api.list.mockResolvedValue([
      hold({ expired: true, expires_at: "2020-01-01T00:00:00Z" }),
      hold({ id: "h2", block_id: "other", network: "10.1.0.0/24" }),
    ]);
    mount();
    expect(await screen.findByText("10.0.8.0/22")).toBeTruthy();
    expect(screen.queryByText("10.1.0.0/24")).toBeNull();
    expect(screen.getByText("Expired")).toBeTruthy();
  });

  it("lists a hold made on another block that overlaps this one (#5695)", async () => {
    api.list.mockResolvedValue([
      hold({ id: "h3", block_id: "parent", network: "10.0.8.0/22" }),
      hold({ id: "h4", block_id: null, network: "10.0.0.0/8" }),
      hold({ id: "h5", block_id: "other", network: "10.1.0.0/24" }),
    ]);
    mount();
    expect(await screen.findByText("10.0.8.0/22")).toBeTruthy();
    expect(screen.getByText("10.0.0.0/8")).toBeTruthy();
    expect(screen.queryByText("10.1.0.0/24")).toBeNull();
    expect(screen.queryByText(/No CIDR in this block/)).toBeNull();
  });

  it("refuses a CIDR outside the block instead of closing as saved (#5695)", async () => {
    api.list.mockResolvedValue([]);
    mount();
    fireEvent.click(await screen.findByText("+ Hold a CIDR"));
    fireEvent.change(screen.getByPlaceholderText("10.0.8.0/22"), {
      target: { value: "10.9.0.0/22" },
    });
    fireEvent.change(screen.getByLabelText(/Reason/), {
      target: { value: "x" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Hold" }));
    expect(await screen.findByText(/not inside 10\.0\.0\.0\/16/)).toBeTruthy();
    expect(api.create).not.toHaveBeenCalled();
  });

  it("pages through a space with more holds than one page (#5695)", async () => {
    const first = Array.from({ length: 1000 }, (_, i) =>
      hold({
        id: `p${i}`,
        network: `10.1.${Math.floor(i / 256)}.${i % 256}/32`,
      }),
    );
    api.list
      .mockResolvedValueOnce(first)
      .mockResolvedValueOnce([hold({ id: "late", network: "10.0.8.0/22" })]);
    mount();
    expect(await screen.findByText("10.0.8.0/22")).toBeTruthy();
    expect(api.list).toHaveBeenCalledTimes(2);
    expect(api.list.mock.calls[1][0]).toMatchObject({ offset: 1000 });
  });

  it("creates a hold", async () => {
    api.list.mockResolvedValue([]);
    api.create.mockResolvedValue(hold());
    mount();
    fireEvent.click(await screen.findByText("+ Hold a CIDR"));
    fireEvent.change(screen.getByPlaceholderText("10.0.8.0/22"), {
      target: { value: "10.0.8.0/22" },
    });
    fireEvent.change(screen.getByLabelText(/Reason/), {
      target: { value: "Falcon" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Hold" }));
    await waitFor(() =>
      expect(api.create).toHaveBeenCalledWith(
        expect.objectContaining({
          space_id: "s1",
          network: "10.0.8.0/22",
          reason: "Falcon",
        }),
      ),
    );
  });

  it("edits a hold and clears its expiry when the date is emptied", async () => {
    const exp = "2030-01-01T12:00:00Z";
    api.list.mockResolvedValue([hold({ expires_at: exp })]);
    api.update.mockResolvedValue(hold());
    mount();
    fireEvent.click(await screen.findByText("Edit"));
    const box = (await screen.findByLabelText(/Expires/)) as HTMLInputElement;
    fireEvent.change(box, { target: { value: "" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(api.update).toHaveBeenCalledWith("h1", { clear_expiry: true }),
    );
  });

  // #5697: the Save sends what the person changed, against the hold read when
  // the dialog opened, so it cannot put back another client's change.
  it("a reason-only Save keeps the expiry another client moved", async () => {
    api.list
      .mockResolvedValueOnce([hold({ expires_at: "2026-12-25T12:00:00Z" })])
      .mockResolvedValue([hold({ expires_at: "2027-03-15T12:00:00Z" })]);
    api.update.mockResolvedValue(hold());
    mount();
    fireEvent.click(await screen.findByText("Edit"));
    const reason = (await screen.findByLabelText(/Reason/)) as HTMLInputElement;
    fireEvent.change(reason, { target: { value: "Falcon 2" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(api.update).toHaveBeenCalledWith("h1", { reason: "Falcon 2" }),
    );
  });

  it("an untouched dialog on an expiry with seconds sends nothing", async () => {
    api.list.mockResolvedValue([hold({ expires_at: "2030-01-01T12:00:37Z" })]);
    api.update.mockResolvedValue(hold());
    mount();
    fireEvent.click(await screen.findByText("Edit"));
    await screen.findByLabelText(/Reason/);
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(screen.queryByLabelText(/Reason/)).toBeNull());
    expect(api.update).not.toHaveBeenCalled();
  });

  it("says so, and does not open, when the hold is gone at open", async () => {
    api.list
      .mockResolvedValueOnce([hold()])
      .mockResolvedValue([hold({ id: "other" })]);
    mount();
    fireEvent.click(await screen.findByText("Edit"));
    expect(await screen.findByText(/may have been deleted/)).toBeTruthy();
    expect(screen.queryByLabelText(/Reason/)).toBeNull();
    expect(api.update).not.toHaveBeenCalled();
  });

  it("says so, and does not open, when the read fails", async () => {
    api.list
      .mockResolvedValueOnce([hold()])
      .mockRejectedValue(new Error("network down"));
    mount();
    fireEvent.click(await screen.findByText("Edit"));
    await waitFor(() => expect(screen.queryByLabelText(/Reason/)).toBeNull());
    expect(await screen.findByText(/Retry/i)).toBeTruthy();
    expect(api.update).not.toHaveBeenCalled();
  });

  it("an expiry-only Save keeps the reason another client changed", async () => {
    api.list
      .mockResolvedValueOnce([hold()])
      .mockResolvedValue([hold({ reason: "Renamed elsewhere" })]);
    api.update.mockResolvedValue(hold());
    mount();
    fireEvent.click(await screen.findByText("Edit"));
    const box = (await screen.findByLabelText(/Expires/)) as HTMLInputElement;
    fireEvent.change(box, { target: { value: "2030-05-05T10:00" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(api.update).toHaveBeenCalled());
    const body = api.update.mock.calls[0][1];
    expect(body).not.toHaveProperty("reason");
    expect(body.expires_at).toBeTruthy();
  });

  it("a reason-only Save on an expired hold sends no expiry", async () => {
    api.list.mockResolvedValue([
      hold({ expired: true, expires_at: "2020-01-01T00:00:00Z" }),
    ]);
    api.update.mockResolvedValue(hold());
    mount();
    fireEvent.click(await screen.findByText("Edit"));
    const reason = (await screen.findByLabelText(/Reason/)) as HTMLInputElement;
    fireEvent.change(reason, { target: { value: "Still wanted" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(api.update).toHaveBeenCalledWith("h1", { reason: "Still wanted" }),
    );
  });

  it("converts a hold to a subnet", async () => {
    api.list.mockResolvedValue([hold()]);
    api.convert.mockResolvedValue(hold({ status: "converted" }));
    mount();
    fireEvent.click(await screen.findByText("Convert to subnet"));
    fireEvent.change(screen.getByLabelText(/Subnet name/), {
      target: { value: "falcon" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Convert" }));
    await waitFor(() =>
      expect(api.convert).toHaveBeenCalledWith("h1", { name: "falcon" }),
    );
  });

  it("releases only after the confirmation, and shows a refusal inside it", async () => {
    api.list.mockResolvedValue([hold()]);
    api.release.mockRejectedValue({
      response: { data: { detail: "Nope" }, status: 409 },
    });
    mount();
    fireEvent.click(await screen.findByText("Release"));
    expect(api.release).not.toHaveBeenCalled();
    fireEvent.click(screen.getAllByRole("button", { name: "Release" }).pop()!);
    await waitFor(() => expect(api.release).toHaveBeenCalledWith("h1"));
    expect(await screen.findByRole("alert")).toBeTruthy();
  });

  it("disables the actions without write permission", async () => {
    perm.write = false;
    api.list.mockResolvedValue([hold()]);
    mount();
    const edit = await screen.findByText("Edit");
    expect((edit as HTMLButtonElement).disabled).toBe(true);
  });
});

describe("HoldsPanel, a failed read (#5654)", () => {
  it("says the holds could not be read, not that none are held", async () => {
    api.list.mockRejectedValue(new Error("Network Error"));
    mount();
    expect(await screen.findByText(/Couldn't load the holds/)).toBeTruthy();
    expect(screen.queryByText(/No CIDR in this block is held/)).toBeNull();
    expect(screen.queryByText(/Holds \(0\)/)).toBeNull();
  });
});
