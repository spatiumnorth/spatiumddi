/**
 * @vitest-environment jsdom
 *
 * A re-read of the plan must not discard unsaved edits (#5139).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => false }),
}));

const { hydrationAction, PlanChangedBanner } =
  await import("./SubnetPlannerEditorPage");

afterEach(cleanup);

const tree = (name: string) =>
  ({
    id: "r",
    network: "10.0.0.0/16",
    name,
    description: "",
    kind: "block",
    children: [],
  }) as never;

describe("hydrationAction", () => {
  it("replaces a clean tree with a newer stored one", () => {
    expect(hydrationAction(false, JSON.stringify(tree("a")), tree("b"))).toBe(
      "replace",
    );
  });
  it("keeps unsaved edits and defers the newer stored tree", () => {
    expect(hydrationAction(true, JSON.stringify(tree("a")), tree("b"))).toBe(
      "defer",
    );
  });
  it("does nothing when the stored tree is the one already copied", () => {
    expect(hydrationAction(true, JSON.stringify(tree("a")), tree("a"))).toBe(
      "none",
    );
  });
});

describe("PlanChangedBanner", () => {
  it("says the plan changed elsewhere and offers a reload", () => {
    const onReload = vi.fn();
    render(<PlanChangedBanner onReload={onReload} />);
    expect(screen.getByRole("alert").textContent).toMatch(/saved elsewhere/);
    fireEvent.click(screen.getByRole("button"));
    expect(onReload).toHaveBeenCalled();
  });
});
