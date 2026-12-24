/**
 * @vitest-environment jsdom
 *
 * Sync DNS says why an address whose name a CNAME holds gets no record
 * (#6090), instead of "In sync".
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

type Answer = (...args: unknown[]) => unknown;
const answers: Record<string, Record<string, Answer>> = {};

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const pending = () => new Promise(() => {});
  const stubs = Object.fromEntries(
    Object.entries(actual)
      .filter(([name, v]) => name.endsWith("Api") && typeof v === "object")
      .map(([name]) => [
        name,
        new Proxy(
          {},
          {
            get: (_t, method) =>
              typeof method === "symbol"
                ? undefined
                : (...args: unknown[]) =>
                    (answers[name]?.[method] ?? pending)(...args),
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

const { DnsSyncModal } = await import("./IPAMPage");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
});

const REASON =
  "held.corp.example holds a CNAME, so no A record can be published there. " +
  "Delete the CNAME, or rename the address.";

const PREVIEW = {
  subnet_id: "sn-1",
  forward_zone_id: "z-1",
  forward_zone_name: "corp.example.",
  reverse_zone_id: null,
  reverse_zone_name: null,
  reverse_zone_names: [],
  missing: [],
  mismatched: [],
  stale: [],
  blocked: [
    {
      ip_id: "ip-1",
      ip_address: "10.1.0.5",
      hostname: "held",
      zone_id: "z-1",
      zone_name: "corp.example.",
      reason: REASON,
      published_name: null,
    },
  ],
};

describe("Sync DNS modal, a name held by a CNAME (#6090)", () => {
  it("lists the address with the reason and does not call it in sync", async () => {
    answers.ipamApi = {
      dnsSyncPreview: () => Promise.resolve(PREVIEW),
      backfillReverseZonesSubnet: () =>
        Promise.resolve({ created: [], skipped: 0 }),
    };
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <DnsSyncModal
            scope={{ kind: "subnet", id: "sn-1", label: "10.1.0.0/24" }}
            onClose={() => {}}
          />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    await screen.findByText("Name held by a CNAME (1)");
    expect(screen.getByText(REASON, { exact: false })).toBeTruthy();
    expect(screen.queryByText(/In sync/)).toBeNull();
  });
});
