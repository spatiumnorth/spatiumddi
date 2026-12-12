/**
 * @vitest-environment jsdom
 *
 * #5099 — a target with no captured chain tells a reader to run a probe only
 * when the reader may: both Probe now buttons, like `POST
 * /tls-certs/{id}/probe`, take write on `tls_cert`.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const TARGET = {
  id: "t1",
  host: "example.test",
  port: 443,
  display_name: null,
  state: "ok",
  issuer_cn: "Test CA",
  not_after: "2027-01-01T00:00:00Z",
  days_remaining: 60,
  source: "manual",
  last_checked_at: "2026-11-01T00:00:00Z",
  serial_number: "SERIAL-5099",
  sans_json: [],
  tags: {},
};

const who = vi.hoisted(() => ({ write: false }));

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
            get: (_t, method) => {
              if (typeof method === "symbol") return undefined;
              if (name === "tlsCertsApi" && method === "list")
                return async () => ({ items: [TARGET], total: 1 });
              if (name === "tlsCertsApi" && method === "get")
                return async () => TARGET;
              if (name === "tlsCertsApi" && method === "chain")
                return async () => ({ chain: [] });
              if (name === "authApi" && method === "myPermissions")
                return async () => ({
                  is_superadmin: false,
                  grants: [
                    { action: "read", resource_type: "*", resource_id: null },
                    ...(who.write
                      ? [
                          {
                            action: "write",
                            resource_type: "tls_cert",
                            resource_id: null,
                          },
                        ]
                      : []),
                  ],
                });
              return pending;
            },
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
  cleanup();
  who.write = false;
});

async function openDetail(write: boolean) {
  who.write = write;
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={["/network/certificates"]}>
        <CertificatesPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  fireEvent.click(
    await screen.findByRole("button", {
      name: "View certificate details for example.test:443",
    }),
  );
  return screen.findByText(/No chain captured yet/);
}

describe("certificate chain empty line (#5099)", () => {
  it("does not tell a reader without write to run a probe", async () => {
    const line = await openDetail(false);
    expect(line.textContent).not.toMatch(/— run a probe/);
    expect(line.textContent).toContain(
      "A user with write permission on certificate targets can run a probe.",
    );
  });

  it("still tells a user with write to run a probe", async () => {
    const line = await openDetail(true);
    expect(line.textContent).toBe("No chain captured yet — run a probe.");
  });
});
