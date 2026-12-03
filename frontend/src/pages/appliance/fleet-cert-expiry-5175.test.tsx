/**
 * @vitest-environment jsdom
 *
 * #5175: the supervisor mTLS cert expiry is visible per appliance, with a
 * warning inside the renewal window and a distinct state once expired.
 */
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { SupervisorCertChip } from "./FleetTab";

afterEach(cleanup);

const inDays = (d: number) =>
  new Date(Date.now() + d * 86_400_000 + 3_600_000).toISOString();

describe("SupervisorCertChip", () => {
  it("shows remaining days outside the window", () => {
    render(<SupervisorCertChip iso={inDays(80)} />);
    expect(screen.getByText("80d remaining")).toBeTruthy();
  });

  it("warns inside the renewal window", () => {
    render(<SupervisorCertChip iso={inDays(12)} />);
    expect(screen.getByText("renewal due · 12d")).toBeTruthy();
  });

  it("flags an expired certificate", () => {
    render(<SupervisorCertChip iso={inDays(-3)} />);
    expect(screen.getByText(/expired 3d ago/)).toBeTruthy();
  });
});
