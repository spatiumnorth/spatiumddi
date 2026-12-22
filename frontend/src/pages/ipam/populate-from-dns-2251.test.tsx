/**
 * @vitest-environment jsdom
 *
 * Populate IPAM from DNS (#2251): the dialog previews first, only commits
 * what was previewed, and says it writes no DNS.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const preview = vi.fn();
const commit = vi.fn();
vi.mock("@/lib/api", async (orig) => ({
  ...(await orig<object>()),
  ipamIoApi: {
    previewPopulateFromDns: (b: unknown) => preview(b),
    commitPopulateFromDns: (b: unknown) => commit(b),
  },
  dnsApi: {
    listGroups: vi.fn().mockResolvedValue([{ id: "g1", name: "internal" }]),
    listZones: vi.fn((gid: string) =>
      Promise.resolve(
        gid === "g1"
          ? [{ id: "z1", group_id: "g1", name: "corp.test.", kind: "forward" }]
          : [{ id: "z2", group_id: "g2", name: "corp.test.", kind: "forward" }],
      ),
    ),
    listViews: vi.fn().mockResolvedValue([]),
  },
}));

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

import { dnsApi } from "@/lib/api";
import { PopulateFromDnsButton } from "./PopulateFromDnsModal";

afterEach(() => {
  cleanup();
  preview.mockReset();
  commit.mockReset();
});

function mount(canWrite = true) {
  const onCommitted = vi.fn();
  render(
    <QueryClientProvider client={new QueryClient()}>
      <PopulateFromDnsButton
        scope={{ subnet_id: "s1" }}
        label="10.0.0.0/24"
        canWrite={canWrite}
        onCommitted={onCommitted}
      />
    </QueryClientProvider>,
  );
  return onCommitted;
}

describe("Populate from DNS dialog", () => {
  it("tells apart two source zones of one name (#5690)", async () => {
    const { dnsApi } = await import("@/lib/api");
    vi.mocked(dnsApi.listGroups).mockResolvedValue([
      { id: "g1", name: "internal" },
      { id: "g2", name: "external" },
    ] as never);
    mount();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: /Populate from DNS/ }));
    await waitFor(() => screen.getByText(/internal/));
    expect(screen.getByText(/corp\.test\. \(internal/)).toBeTruthy();
    expect(screen.getByText(/corp\.test\. \(external/)).toBeTruthy();
  });

  it("labels the outside figure as records (#5521)", async () => {
    preview.mockResolvedValue({
      records_scanned: 11,
      subnets_in_scope: 1,
      counts: {},
      reasons: {},
      dynamic_unknown: 0,
      outside: [{ network: "192.168.77.0/24", records: 11, sample: [] }],
      outside_total: 11,
      total_items: 0,
      items: [],
    });
    mount();
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: /Populate from DNS/ }));
    await user.click(screen.getByRole("button", { name: "Preview" }));
    await waitFor(() => screen.getByTestId("populate-preview"));
    expect(screen.getByText("Records outside every subnet: 11")).toBeTruthy();
  });

  it("previews, then commits the same choices, and says no DNS is written", async () => {
    preview.mockResolvedValue({
      records_scanned: 2,
      subnets_in_scope: 1,
      counts: { new: 1, dynamic: 1 },
      reasons: {},
      dynamic_unknown: 0,
      outside: [],
      outside_total: 0,
      total_items: 1,
      items: [
        {
          address: "10.0.0.5",
          subnet: "10.0.0.0/24",
          category: "new",
          reason: "",
          hostname: "web1",
          existing_hostname: null,
          ptr: "none",
          records: [
            {
              id: "r1",
              zone_name: "corp.test.",
              name: "web1",
              fqdn: "web1.corp.test",
              record_type: "A",
              dynamic: false,
            },
          ],
        },
      ],
    });
    commit.mockResolvedValue({
      created: 1,
      linked: 0,
      updated: 0,
      skipped: 1,
      errors: [],
    });
    const user = userEvent.setup();
    const onCommitted = mount();
    await user.click(screen.getByRole("button", { name: /Populate from DNS/ }));
    expect(screen.getByText(/It writes no DNS/)).toBeTruthy();
    const populate = screen.getByRole("button", { name: "Populate IPAM" });
    expect((populate as HTMLButtonElement).disabled).toBe(true);
    await user.selectOptions(screen.getByLabelText("Status"), "reserved");
    await user.click(screen.getByRole("button", { name: "Preview" }));
    await waitFor(() => screen.getByTestId("populate-preview"));
    expect(screen.getByText("web1.corp.test")).toBeTruthy();
    await user.click(populate);
    await waitFor(() => expect(commit).toHaveBeenCalled());
    expect(commit.mock.calls[0][0]).toMatchObject({
      subnet_id: "s1",
      status: "reserved",
      dynamic_action: "skip",
    });
    expect(onCommitted).toHaveBeenCalled();
    expect(screen.getByText(/No DNS record was/)).toBeTruthy();
  });

  it("is disabled without write permission", () => {
    mount(false);
    expect(
      (
        screen.getByRole("button", {
          name: /Populate from DNS/,
        }) as HTMLButtonElement
      ).disabled,
    ).toBe(true);
  });
});

describe("Populate from DNS dialog, a failed zone read (#5654)", () => {
  it("says the zones could not be read instead of drawing no boxes", async () => {
    vi.mocked(dnsApi.listGroups).mockRejectedValueOnce(
      new Error("Network Error"),
    );
    render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <PopulateFromDnsButton
          scope={{ subnet_id: "s1" }}
          label="10.0.0.0/24"
          canWrite
          onCommitted={vi.fn()}
        />
      </QueryClientProvider>,
    );
    await userEvent
      .setup()
      .click(screen.getByRole("button", { name: /Populate from DNS/ }));
    expect(await screen.findByText(/Couldn't load the zones/)).toBeTruthy();
  });

  it("says so when every group's zone read failed", async () => {
    vi.mocked(dnsApi.listGroups).mockResolvedValueOnce([
      { id: "g1" },
      { id: "g2" },
    ] as never);
    vi.mocked(dnsApi.listZones)
      .mockRejectedValueOnce(new Error("Network Error"))
      .mockRejectedValueOnce(new Error("Network Error"));
    render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <PopulateFromDnsButton
          scope={{ subnet_id: "s1" }}
          label="10.0.0.0/24"
          canWrite
          onCommitted={vi.fn()}
        />
      </QueryClientProvider>,
    );
    await userEvent
      .setup()
      .click(screen.getByRole("button", { name: /Populate from DNS/ }));
    expect(await screen.findByText(/Couldn't load the zones/)).toBeTruthy();
  });

  it("still lists the zones of the groups that answered when one failed", async () => {
    vi.mocked(dnsApi.listGroups).mockResolvedValueOnce([
      { id: "g1" },
      { id: "g2" },
    ] as never);
    vi.mocked(dnsApi.listZones).mockRejectedValueOnce(new Error("Forbidden"));
    render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <PopulateFromDnsButton
          scope={{ subnet_id: "s1" }}
          label="10.0.0.0/24"
          canWrite
          onCommitted={vi.fn()}
        />
      </QueryClientProvider>,
    );
    await userEvent
      .setup()
      .click(screen.getByRole("button", { name: /Populate from DNS/ }));
    expect(await screen.findByText("corp.test.")).toBeTruthy();
    expect(screen.queryByText(/Couldn't load the zones/)).toBeNull();
  });
});
