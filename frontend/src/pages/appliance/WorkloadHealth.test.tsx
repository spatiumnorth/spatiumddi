/**
 * @vitest-environment jsdom
 *
 * #2945 — the restart chip is amber only for a recent restart.
 */
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { WorkloadHealth } from "./ClusterOverview";
import type { ClusterWorkloadHealth } from "@/lib/api";

afterEach(cleanup);

const wl = (over: Partial<ClusterWorkloadHealth>): ClusterWorkloadHealth => ({
  component: "api",
  kind: "Deployment",
  ready: 1,
  total: 1,
  restarts: 4,
  jobs_running: 0,
  status: "healthy",
  ...over,
});

describe("WorkloadHealth restart chip", () => {
  it("is amber when a restart is recent", () => {
    render(<WorkloadHealth workloads={[wl({ recent_restarts: 1 })]} />);
    const chip = screen.getByTestId("restart-chip");
    expect(chip.className).toContain("amber");
    expect(chip.textContent).toContain("4");
  });

  it("is dim, not amber, when the restarts are old", () => {
    render(<WorkloadHealth workloads={[wl({ recent_restarts: 0 })]} />);
    const chip = screen.getByTestId("restart-chip");
    expect(chip.className).not.toContain("amber");
    expect(chip.className).toContain("muted");
    expect(chip.getAttribute("title")).toContain("none in the last 15 min");
  });

  it("shows no chip at zero lifetime restarts", () => {
    render(<WorkloadHealth workloads={[wl({ restarts: 0 })]} />);
    expect(screen.queryByTestId("restart-chip")).toBeNull();
  });
});

describe("WorkloadHealth, a database copy that is kept aside (#6609)", () => {
  const pg = "spatium-control-spatiumddi-postgresql";
  const found = {
    instance: `${pg}-3`,
    node: "member-1",
    kind: "second_copy",
    detail: `is kept aside: its node runs ${pg}-2`,
    advice: "Nothing was deleted.",
    since: null,
  };
  const db = (over: Partial<typeof found>) =>
    wl({
      component: "database",
      restarts: 0,
      ready: 2,
      total: 3,
      status: "degraded",
      findings: [{ ...found, ...over } as never],
    });

  it("says in full which copy, where, and what to do", () => {
    render(<WorkloadHealth workloads={[wl({}), db({})]} />);
    expect(screen.getByTestId("finding-advice").textContent).toBe(
      `${pg}-3 (member-1) is kept aside: its node runs ${pg}-2. Nothing was deleted.`,
    );
    expect(screen.getByText(`${pg}-3 kept aside`)).toBeTruthy();
  });

  it("names no node for a copy that has none yet", () => {
    render(
      <WorkloadHealth
        workloads={[
          db({ kind: "no_node", node: null as never, detail: "is not made" }),
        ]}
      />,
    );
    expect(screen.getByTestId("finding-advice").textContent).toBe(
      `${pg}-3 is not made. Nothing was deleted.`,
    );
    expect(screen.getByText(`${pg}-3 waits for a node`)).toBeTruthy();
  });

  it("keeps the other findings to the chip", () => {
    render(
      <WorkloadHealth
        workloads={[
          db({ kind: "not_ready", advice: null as never }),
          wl({
            component: "x",
            findings: [
              { ...found, kind: "not_streaming", advice: undefined } as never,
            ],
          }),
        ]}
      />,
    );
    expect(screen.queryByTestId("finding-advice")).toBeNull();
    expect(screen.getByText(`${pg}-3 not ready`)).toBeTruthy();
    expect(screen.getByText(`${pg}-3 not replicating`)).toBeTruthy();
  });
});
