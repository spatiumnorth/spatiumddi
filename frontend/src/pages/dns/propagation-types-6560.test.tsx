/**
 * @vitest-environment jsdom
 *
 * "Check propagation" shows the type it asks about, ALIAS is asked about as A,
 * and an empty answer is not called NXDOMAIN (#6560).
 */
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, describe, expect, it, vi } from "vitest";

const asked: string[] = [];

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    dnsApi: {
      ...actual.dnsApi,
      defaultResolvers: () => Promise.resolve([]),
      checkPropagation: (body: { record_type: string }) => {
        asked.push(body.record_type);
        return Promise.resolve({
          name: "www.example.com",
          record_type: body.record_type,
          queried_at_ms: 0,
          results: [
            {
              resolver: "192.0.2.53",
              name: null,
              status: "nodata",
              rtt_ms: 1,
              answers: [],
              error: null,
            },
          ],
        });
      },
    },
  };
});

const { PropagationCheckModal } = await import("./PropagationCheckModal");

afterEach(() => {
  cleanup();
  asked.length = 0;
});

async function draw(recordType: string) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <PropagationCheckModal
        fqdn="www.example.com"
        recordType={recordType}
        onClose={() => {}}
      />
    </QueryClientProvider>,
  );
  await screen.findByText("192.0.2.53");
  return (screen.getByLabelText("Record type") as HTMLSelectElement).value;
}

describe("propagation check record types (#6560)", () => {
  it("shows HTTPS for an HTTPS record and says there is no record", async () => {
    expect(await draw("HTTPS")).toBe("HTTPS");
    expect(screen.getByText("No record")).toBeTruthy();
    expect(screen.queryByText("NXDOMAIN")).toBeNull();
  });

  it("asks about an ALIAS as A", async () => {
    await draw("ALIAS");
    expect(asked).toEqual(["A"]);
  });
});
