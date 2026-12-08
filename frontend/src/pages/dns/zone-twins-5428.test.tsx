/**
 * @vitest-environment jsdom
 *
 * New DNS Pool's zone picker and a new API token's zone binding drew two
 * zones of one name in two views of a group by the name alone (#5428).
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
import { MemoryRouter } from "react-router-dom";
import type { ReactNode } from "react";
import type { DNSZone } from "@/lib/api";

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
                    (answers[name]?.[method as string] ?? pending)(...args),
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { PickGroupZoneModal } = await import("./DNSPoolsPage");
const { CreateTokenModal } = await import("../admin/ApiTokensPage");

afterEach(() => {
  cleanup();
  for (const k of Object.keys(answers)) delete answers[k];
});

const zone = (id: string, name: string, view_id: string | null) =>
  ({
    id,
    group_id: "g1",
    view_id,
    name,
    kind: "forward",
    zone_type: "primary",
  }) as DNSZone;

function answer(api: string, method: string, fn: Answer) {
  (answers[api] ??= {})[method] = fn;
}

function dns() {
  answer("authApi", "myPermissions", () =>
    Promise.resolve({ is_superadmin: true, grants: [] }),
  );
  answer("dnsApi", "listZones", () =>
    Promise.resolve([
      zone("z-in", "fa.test.", "v-in"),
      zone("z-out", "fa.test.", "v-out"),
      zone("z-other", "other.test.", null),
    ]),
  );
  answer("dnsApi", "listGroups", () =>
    Promise.resolve([{ id: "g1", name: "Lab" }]),
  );
  answer("dnsApi", "listViews", () =>
    Promise.resolve([
      { id: "v-in", name: "inside" },
      { id: "v-out", name: "outside" },
    ]),
  );
}

function open(ui: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

async function texts(select: () => HTMLSelectElement) {
  return waitFor(() => {
    const out = Object.fromEntries(
      [...select().options].map((o) => [o.value, o.textContent ?? ""]),
    );
    expect(out["z-in"]).toBeTruthy();
    expect(out["z-out"]).toBeTruthy();
    expect(out["z-in"]).toMatch(/inside/);
    expect(out["z-out"]).toMatch(/outside/);
    expect(out["z-in"]).not.toEqual(out["z-out"]);
    return out;
  });
}

describe("zone pickers outside IPAM (#5428)", () => {
  it("New Pool's zone select labels same-named zones by view", async () => {
    dns();
    open(<PickGroupZoneModal onPick={() => {}} onClose={() => {}} />);
    const group = (await screen.findByLabelText(
      "Server group",
    )) as HTMLSelectElement;
    await waitFor(() => expect(group.options.length).toBeGreaterThan(1));
    fireEvent.change(group, { target: { value: "g1" } });
    const out = await texts(
      () => screen.getByLabelText("Zone") as HTMLSelectElement,
    );
    expect(out["z-other"]).toBe("other.test (primary)");
  });

  it("the API token's zone binding labels same-named zones by view", async () => {
    dns();
    open(<CreateTokenModal onClose={() => {}} onCreated={() => {}} />);
    const bind = await screen.findByLabelText(/Bind to a resource/i);
    fireEvent.change(bind, { target: { value: "dns_zone" } });
    const group = (await screen.findByLabelText(
      "DNS group to bind",
    )) as HTMLSelectElement;
    await waitFor(() => expect(group.options.length).toBeGreaterThan(1));
    fireEvent.change(group, { target: { value: "g1" } });
    const out = await texts(
      () => screen.getByLabelText("DNS zone to bind") as HTMLSelectElement,
    );
    expect(out["z-other"]).toBe("other.test.");
  });
});
