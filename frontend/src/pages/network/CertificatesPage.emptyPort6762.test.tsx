/**
 * @vitest-environment jsdom
 *
 * An emptied Port box is refused, as an emptied Host is, and never saved as
 * 443 (#6762). A target that an edit moved is checked at once, as a new one
 * is, so the list does not stay on "unknown".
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

const h = vi.hoisted(() => ({
  update: vi.fn(),
  probe: vi.fn(),
  list: vi.fn(),
  saved: {} as Record<string, unknown>,
}));

const ROW: Record<string, unknown> = {
  id: "r1",
  host: "example.test",
  port: 8443,
  server_name: null,
  display_name: null,
  interval_hours: null,
  enabled: true,
  source: "manual",
  state: "unknown",
};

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
                : name === "authApi" && method === "myPermissions"
                  ? async () => ({ is_superadmin: true, grants: [] })
                  : name === "tlsCertsApi" && method === "list"
                    ? async () => {
                        h.list();
                        return { items: [ROW], total: 1 };
                      }
                    : name === "tlsCertsApi" && method === "get"
                      ? async () => ROW
                      : name === "tlsCertsApi" && method === "update"
                        ? async (...a: unknown[]) => {
                            h.update(...a);
                            return { ...ROW, ...h.saved };
                          }
                        : name === "tlsCertsApi" && method === "probeNow"
                          ? async (...a: unknown[]) => {
                              h.probe(...a);
                              return ROW;
                            }
                          : pending,
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ enabled: () => true, ready: true }),
}));

const { CertificatesPage } = await import("./CertificatesPage");

afterEach(() => {
  h.saved = {};
  cleanup();
  vi.clearAllMocks();
});

async function editPort(value: string) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <CertificatesPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  fireEvent.click(await screen.findByTitle("Edit"));
  fireEvent.change(await screen.findByLabelText("Port"), {
    target: { value },
  });
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
}

describe("certificate target port", () => {
  it("refuses an emptied box instead of saving 443", async () => {
    await editPort("");
    expect(await screen.findByText("Port is required")).toBeTruthy();
    expect(h.update).not.toHaveBeenCalled();
  });

  it("saves a port that was typed", async () => {
    await editPort("9443");
    await waitFor(() =>
      expect(h.update).toHaveBeenCalledWith("r1", { port: 9443 }),
    );
  });

  it("checks a moved target at once and reads the list again", async () => {
    await editPort("9443");
    await waitFor(() => expect(h.probe).toHaveBeenCalledWith("r1"));
    await waitFor(() => expect(h.list.mock.calls.length).toBeGreaterThan(2));
  });

  it("leaves a target alone whose certificate still stands", async () => {
    h.saved = { state: "ok" };
    await editPort("9443");
    await waitFor(() => expect(h.list.mock.calls.length).toBeGreaterThan(1));
    expect(h.probe).not.toHaveBeenCalled();
  });
});
