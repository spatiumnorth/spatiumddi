/**
 * @vitest-environment jsdom
 *
 * #4728: the view editor's rebinding-protection section. Off by default, the
 * ranges / allowed-domain boxes appear once it is on, empty boxes send null,
 * and an edit sends only what changed.
 *
 * Every API call stays pending unless a test answers it.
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
import type { DNSView } from "@/lib/api";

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

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { ViewModal } = await import("./DNSPage");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
});

function answer(api: string, method: string, fn: Answer) {
  (answers[api] ??= {})[method] = fn;
}

const view: DNSView = {
  id: "v1",
  group_id: "grp-1",
  name: "guest",
  description: "",
  match_clients: ["10.9.0.0/16"],
  match_destinations: [],
  recursion: true,
  order: 0,
  allow_query: null,
  allow_query_cache: null,
  forwarders: null,
  forward_policy: null,
  forward_transport: "do53",
  forward_tls_hostname: null,
  deny_answer_private: false,
  deny_answer_ranges: null,
  deny_answer_except_from: null,
  created_at: "2026-01-01T00:00:00Z",
  modified_at: "2026-01-01T00:00:00Z",
};

function open(row: DNSView) {
  answer("dnsApi", "listViews", () => Promise.resolve([row]));
  answer("dnsApi", "forwarderPresets", () =>
    Promise.resolve({ version: "test", presets: [] }),
  );
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <ViewModal groupId="grp-1" view={row} onClose={() => {}} />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("view rebinding protection (#4728)", () => {
  it("is off by default, hides the lists, and an untouched save sends nothing", async () => {
    const update = vi.fn(() => Promise.resolve(view));
    answer("dnsApi", "updateView", update);
    open(view);
    const box = (await screen.findByLabelText(
      "Refuse answers that map a name to a private address",
    )) as HTMLInputElement;
    expect(box.checked).toBe(false);
    expect(screen.queryByLabelText("Address ranges")).toBeNull();
    fireEvent.click(screen.getByText("Save changes"));
    await waitFor(() => expect(update).not.toHaveBeenCalled());
  });

  it("sends the switch and the allowed domains, ranges left null for the default", async () => {
    const update = vi.fn(() => Promise.resolve(view));
    answer("dnsApi", "updateView", update);
    open(view);
    fireEvent.click(
      await screen.findByLabelText(
        "Refuse answers that map a name to a private address",
      ),
    );
    fireEvent.change(screen.getByLabelText("Allowed domains"), {
      target: { value: "partner.example.com\n corp.example " },
    });
    fireEvent.click(screen.getByText("Save changes"));
    await waitFor(() => expect(update).toHaveBeenCalledTimes(1));
    expect(update).toHaveBeenCalledWith("grp-1", "v1", {
      deny_answer_private: true,
      deny_answer_except_from: ["partner.example.com", "corp.example"],
    });
  });

  it("opens a stored view with its values and turning it off sends only the switch", async () => {
    const update = vi.fn(() => Promise.resolve(view));
    answer("dnsApi", "updateView", update);
    open({
      ...view,
      deny_answer_private: true,
      deny_answer_ranges: ["10.0.0.0/8"],
    });
    const ranges = (await screen.findByLabelText(
      "Address ranges",
    )) as HTMLTextAreaElement;
    expect(ranges.value).toBe("10.0.0.0/8");
    expect((ranges.closest("details") as HTMLDetailsElement).open).toBe(true);
    fireEvent.click(
      screen.getByLabelText(
        "Refuse answers that map a name to a private address",
      ),
    );
    fireEvent.click(screen.getByText("Save changes"));
    await waitFor(() => expect(update).toHaveBeenCalledTimes(1));
    expect(update).toHaveBeenCalledWith("grp-1", "v1", {
      deny_answer_private: false,
    });
  });
});
