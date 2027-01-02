/**
 * @vitest-environment jsdom
 *
 * The permission hint only appears on a 403 (#5664).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const getTldRegistry = vi.fn();

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...actual,
    dnsApi: { getTldRegistry, refreshTldRegistry: vi.fn() },
  };
});

const { TldRegistrySection } = await import("./TldRegistrySection");

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

function mount() {
  render(
    <QueryClientProvider client={new QueryClient()}>
      <TldRegistrySection isSuperadmin />
    </QueryClientProvider>,
  );
}

describe("TLD registry load failure (#5664)", () => {
  it("names the permission only on a 403", async () => {
    getTldRegistry.mockRejectedValueOnce({
      isAxiosError: true,
      response: { status: 403, data: { detail: "Forbidden" } },
    });
    mount();
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("needs permission to read DNS");
  });

  it("does not blame permissions on a server error", async () => {
    getTldRegistry.mockRejectedValueOnce({
      isAxiosError: true,
      response: { status: 500, data: { detail: "boom" } },
    });
    mount();
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("boom");
    expect(alert.textContent).not.toContain("permission");
  });
});
