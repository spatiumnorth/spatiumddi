/**
 * @vitest-environment jsdom
 */
import { describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const simulate = vi.fn();
vi.mock("@/lib/api", async (orig) => {
  const actual = await orig<typeof import("@/lib/api")>();
  return { ...actual, dnsApi: { ...actual.dnsApi, simulate } };
});

const { SimulateModal } = await import("./SimulateModal");

describe("SimulateModal (#4726)", () => {
  it("sends the form and shows the view, rule and answer", async () => {
    simulate.mockResolvedValue({
      group_id: "g",
      group_name: "G",
      client_ip: "10.9.1.1",
      tsig_key: null,
      qname: "www.games.test",
      qtype: "A",
      view: "kids",
      disposition: "rpz",
      rcode: "NXDOMAIN",
      answers: [],
      zone: null,
      rpz: null,
      steps: [
        {
          stage: "view",
          outcome: "kids",
          reason: "match-clients matched 10.9.0.0/16",
        },
        {
          stage: "rpz",
          outcome: "block",
          reason: "list no-games, rule *.games.test",
        },
      ],
      view_trace: [{ view: "kids", matched: true, reason: "matched" }],
      notes: [],
    });
    const qc = new QueryClient();
    render(
      <QueryClientProvider client={qc}>
        <SimulateModal
          group={{ id: "g", name: "G" } as never}
          onClose={() => {}}
        />
      </QueryClientProvider>,
    );
    const user = userEvent.setup();
    await user.type(screen.getByLabelText("Client IP"), "10.9.1.1");
    await user.type(screen.getByLabelText("Query name"), "www.games.test");
    await user.click(screen.getByRole("button", { name: /simulate/i }));
    await waitFor(() =>
      expect(simulate).toHaveBeenCalledWith({
        group_id: "g",
        client_ip: "10.9.1.1",
        name: "www.games.test",
        record_type: "A",
      }),
    );
    const out = await screen.findByTestId("simulation-result");
    expect(out.textContent).toContain("NXDOMAIN");
    expect(out.textContent).toContain("in view kids");
    expect(out.textContent).toContain("rule *.games.test");
  });
});
