/**
 * @vitest-environment jsdom
 *
 * #5259 — From Template offers the group's views and sends the one chosen;
 * with no view it says the zone is served in every view.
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
import type { DNSView } from "@/lib/api";

const create = vi.fn((_g: string, body: Record<string, unknown>) =>
  Promise.resolve({ id: "z1", ...body }),
);

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    dnsApi: {
      ...actual.dnsApi,
      listZoneTemplates: () =>
        Promise.resolve({
          templates: [
            {
              id: "mail-basic",
              name: "Email zone",
              category: "Mail",
              description: "Mail records",
              record_count: 1,
              parameters: [],
            },
          ],
        }),
      createZoneFromTemplate: (g: string, body: Record<string, unknown>) =>
        create(g, body),
    },
  };
});

const { ZoneTemplateModal } = await import("./ZoneTemplateModal");

const views = [
  { id: "v-a", name: "internal" },
  { id: "v-b", name: "external" },
] as DNSView[];

async function open(v: DNSView[] | undefined) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <ZoneTemplateModal
        groupId="grp-1"
        views={v}
        onClose={() => {}}
        onCreated={() => {}}
      />
    </QueryClientProvider>,
  );
  fireEvent.click(await screen.findByText("Email zone"));
  fireEvent.change(await screen.findByLabelText("Zone name"), {
    target: { value: "corp.test" },
  });
}

afterEach(() => {
  cleanup();
  create.mockClear();
});

describe("ZoneTemplateModal view choice (#5259)", () => {
  it("sends the chosen view", async () => {
    await open(views);
    fireEvent.change(screen.getByLabelText("View (optional)"), {
      target: { value: "v-b" },
    });
    expect(
      screen.queryByText(/served to the clients of every view/),
    ).toBeNull();
    fireEvent.click(screen.getByText("Create zone"));
    await waitFor(() => expect(create).toHaveBeenCalled());
    expect(create.mock.calls[0][1].view_id).toBe("v-b");
  });

  it("says no view serves every view, and sends null", async () => {
    await open(views);
    expect(
      screen.getByText(/served to the clients of every view/),
    ).toBeTruthy();
    fireEvent.click(screen.getByText("Create zone"));
    await waitFor(() => expect(create).toHaveBeenCalled());
    expect(create.mock.calls[0][1].view_id).toBeNull();
  });

  it("shows no view field in a group without views", async () => {
    await open([]);
    expect(screen.queryByLabelText("View (optional)")).toBeNull();
  });
});
