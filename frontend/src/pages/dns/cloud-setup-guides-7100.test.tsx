/**
 * @vitest-environment jsdom
 *
 * The setup guides of Route 53 and DigitalOcean fit what Add Zone does there
 * (#7100).
 */
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

const pending = () => new Promise<never>(() => {});

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    settingsApi: { ...actual.settingsApi, get: pending },
    dnsApi: {
      ...actual.dnsApi,
      listGroups: pending,
      listServers: pending,
      listZones: pending,
    },
  };
});

const { ServerModal } = await import("./DNSPage");

afterEach(cleanup);

function guideFor(driver: string) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <ServerModal groupId="g1" onClose={() => {}} />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  const select = screen
    .getAllByRole("combobox")
    .find((el) =>
      Array.from((el as HTMLSelectElement).options).some(
        (o) => o.value === driver,
      ),
    ) as HTMLSelectElement;
  fireEvent.change(select, { target: { value: driver } });
  return screen.getByText(/setup guide/).closest("details")?.textContent ?? "";
}

describe("hosted provider setup guides (#7100)", () => {
  it("Route 53 names the rights to add and delete zones", () => {
    const text = guideFor("route53");
    expect(text).toContain("route53:CreateHostedZone");
    expect(text).toContain("route53:DeleteHostedZone");
  });

  it("DigitalOcean does not ask for the domain to be added first", () => {
    const text = guideFor("digitalocean");
    expect(text).not.toContain("must already be added");
    expect(text).toContain("Add Zone adds a new one there");
  });
});
