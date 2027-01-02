/**
 * @vitest-environment jsdom
 *
 * The Compliance heading points at a subnet's Edit only for a reader who may
 * write subnets (#5771).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

let grants: { action: string; resource_type: string; resource_id: null }[] = [];

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      myPermissions: () => Promise.resolve({ is_superadmin: false, grants }),
    },
    ipamApi: {
      ...actual.ipamApi,
      listSubnets: () => Promise.resolve([]),
      listSpaces: () => Promise.resolve([]),
    },
  };
});

const { CompliancePage } = await import("./CompliancePage");

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <CompliancePage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

afterEach(cleanup);

describe("Compliance heading (#5771)", () => {
  it("tells a reader who may write subnets to use the Edit button", async () => {
    grants = [{ action: "write", resource_type: "subnet", resource_id: null }];
    renderPage();
    await screen.findByText(/with its Edit button in IPAM/);
    expect(document.body.textContent).not.toContain("Edit Subnet modal");
  });

  it("says who may, to a reader who may not", async () => {
    grants = [{ action: "read", resource_type: "subnet", resource_id: null }];
    renderPage();
    await screen.findByText(
      /Setting these flags needs write permission on subnets\./,
    );
    expect(document.body.textContent).not.toContain("Edit");
  });
});
