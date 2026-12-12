/**
 * @vitest-environment jsdom
 *
 * #5368: each node's k3s certificate expiry is shown next to the supervisor
 * certificate's, with an in-progress renewal and the last failure.
 */
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import type { ApplianceRow } from "@/lib/api";
import { K3sCertCell, K3sCertDetailRows } from "./FleetTab";

afterEach(cleanup);

const inDays = (d: number) =>
  new Date(Date.now() + d * 86_400_000 + 3_600_000).toISOString();

function row(over: Partial<ApplianceRow>): ApplianceRow {
  return {
    k3s_api_cert_expires_at: null,
    k3s_cert_rotate_requested_at: null,
    k3s_cert_rotate_last_error: null,
    ...over,
  } as unknown as ApplianceRow;
}

describe("Fleet: k3s certificate expiry (#5368)", () => {
  it("shows the k3s expiry in the table cell", () => {
    render(<K3sCertCell row={row({ k3s_api_cert_expires_at: inDays(200) })} />);
    expect(screen.getByText("k3s")).toBeTruthy();
    expect(screen.getByText("200d remaining")).toBeTruthy();
  });

  it("shows nothing for a node that reports no k3s certificate", () => {
    const { container } = render(<K3sCertCell row={row({})} />);
    expect(container.textContent).toBe("");
  });

  it("flags an expiring certificate and says it renews itself", () => {
    render(
      <dl>
        <K3sCertDetailRows row={row({ k3s_api_cert_expires_at: inDays(5) })} />
      </dl>,
    );
    const chip = screen.getByText("expires in 5d");
    expect(chip.getAttribute("title")).toMatch(/Renewed automatically/);
  });

  it("shows a renewal in progress and the last failure", () => {
    render(
      <dl>
        <K3sCertDetailRows
          row={row({
            k3s_api_cert_expires_at: inDays(40),
            k3s_cert_rotate_requested_at: new Date().toISOString(),
            k3s_cert_rotate_last_error: "rotate_failed",
          })}
        />
      </dl>,
    );
    expect(screen.getByText("renewal in progress")).toBeTruthy();
    expect(screen.getByRole("alert").textContent).toMatch(
      /Last renewal attempt failed: rotate_failed/,
    );
  });
});
