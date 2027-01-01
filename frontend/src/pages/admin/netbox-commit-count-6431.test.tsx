/**
 * @vitest-environment jsdom
 *
 * The NetBox import's confirmation counts new rows: one that already exists
 * gets Skip or Overwrite and is not "new" (#6431).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const preview = vi.fn();

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    ipamApi: { listSpaces: () => Promise.resolve([]) },
    netboxImportApi: { preview },
  };
});

vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return { ...actual, usePermissions: () => ({ isSuperadmin: true }) };
});

const { NetBoxImportPage } = await import("./NetBoxImportPage");

afterEach(cleanup);

const collision = (kind: string, key: string) => ({
  kind,
  key,
  existing_id: "x",
  reason: "exists",
  action: "skip",
});

describe("NetBox import confirmation (#6431)", () => {
  it("does not count existing rows as new", async () => {
    preview.mockResolvedValue({
      source: "netbox",
      customers: [],
      sites: [],
      vrfs: [],
      spaces: [],
      vlans: [],
      blocks: [{ network: "10.0.0.0/16", space_name: "S" }],
      subnets: [
        { network: "10.0.1.0/24", space_name: "S" },
        { network: "10.0.2.0/24", space_name: "S" },
      ],
      addresses: [],
      conflicts: [
        collision("ip_block", "ip_block:S:10.0.0.0/16"),
        collision("subnet", "subnet:S:10.0.1.0/24"),
        // Not part of the sum, so it takes nothing off it.
        collision("custom_field", "custom_field:subnet:tier"),
      ],
      warnings: [],
      counts: {},
    });
    render(
      <QueryClientProvider client={new QueryClient()}>
        <MemoryRouter>
          <NetBoxImportPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    fireEvent.change(screen.getByPlaceholderText(/https:\/\//), {
      target: { value: "https://netbox.example" },
    });
    fireEvent.change(document.querySelector('input[type="password"]')!, {
      target: { value: "t" },
    });
    fireEvent.click(screen.getByRole("button", { name: /preview/i }));
    fireEvent.click(await screen.findByRole("button", { name: /commit/i }));

    const sentence = await screen.findByText(/This writes/);
    expect(sentence.textContent).toMatch(/This writes (up to )?1 new entities/);
  });

  it("offers the commit when every row exists and one is set to Overwrite", async () => {
    preview.mockResolvedValue({
      source: "netbox",
      customers: [],
      sites: [],
      vrfs: [],
      spaces: [],
      vlans: [],
      blocks: [{ network: "10.0.0.0/16", space_name: "S" }],
      subnets: [{ network: "10.0.1.0/24", space_name: "S" }],
      addresses: [],
      conflicts: [
        collision("ip_block", "ip_block:S:10.0.0.0/16"),
        collision("subnet", "subnet:S:10.0.1.0/24"),
      ],
      warnings: [],
      counts: {},
    });
    render(
      <QueryClientProvider client={new QueryClient()}>
        <MemoryRouter>
          <NetBoxImportPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    fireEvent.change(screen.getByPlaceholderText(/https:\/\//), {
      target: { value: "https://netbox.example" },
    });
    fireEvent.change(document.querySelector('input[type="password"]')!, {
      target: { value: "t" },
    });
    fireEvent.click(screen.getByRole("button", { name: /preview/i }));
    const commit = await screen.findByRole("button", { name: /commit/i });
    expect(commit).toHaveProperty("disabled", true);
    expect(screen.getByText(/Choose Overwrite on a row above/)).toBeTruthy();

    fireEvent.change(screen.getAllByDisplayValue("Skip")[1], {
      target: { value: "overwrite" },
    });
    expect(commit).toHaveProperty("disabled", false);
    expect(screen.queryByText(/Choose Overwrite on a row above/)).toBeNull();
    fireEvent.click(commit);
    const sentence = await screen.findByText(/This writes/);
    expect(sentence.textContent).toMatch(
      /up to 0 new entities.*overwrites 1 that already exist/,
    );
  });
});
