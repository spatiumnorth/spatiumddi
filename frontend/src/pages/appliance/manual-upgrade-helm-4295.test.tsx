/**
 * @vitest-environment jsdom
 *
 * #4295 — the Manual upgrade dialog must not hardcode a Helm release name
 * (the chart default is not what operators install under) and must name
 * the namespace.
 *
 * #7185 / #7189 — the version goes into .env (not in front of the Compose
 * command), Helm clears image.tag, and an older release gets no command.
 */
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render } from "@testing-library/react";
import { ManualApplyModal } from "./ReleasesTab";

afterEach(cleanup);

function renderDialog(tag: string, installedVersion: string) {
  render(
    <ManualApplyModal
      tag={tag}
      installedVersion={installedVersion}
      onClose={() => {}}
    />,
  );
}

function command(marker: string): string {
  return (
    Array.from(document.querySelectorAll("pre"))
      .map((p) => p.textContent ?? "")
      .find((t) => t.includes(marker)) ?? ""
  );
}

describe("ManualApplyModal helm command", () => {
  it("uses release + namespace placeholders, not a bare release name", () => {
    renderDialog("1.0.0", "2026.09.04-1");
    const cmd = command("helm upgrade");
    expect(cmd).toMatch(/helm upgrade <release>/);
    expect(cmd).toMatch(/-n <namespace>/);
    expect(cmd).not.toMatch(/helm upgrade spatiumddi/);
    expect(cmd).toContain("helm list -A");
    expect(cmd).toContain("--reuse-values");
    expect(cmd).toContain("--version 1.0.0");
  });

  it("clears image.tag so the images follow the chart (#7189)", () => {
    renderDialog("1.1.2", "1.1.0");
    expect(command("helm upgrade")).toMatch(/--set image\.tag= \\\n/);
  });
});

describe("ManualApplyModal compose command", () => {
  it("puts the version in .env, not in front of the command (#7185)", () => {
    renderDialog("1.1.2", "1.1.0");
    const cmd = command("docker compose");
    expect(cmd).toContain("set SPATIUMDDI_VERSION=1.1.2 in .env");
    expect(cmd).toContain("--profile");
    expect(cmd).toMatch(/^docker compose pull && docker compose up -d$/m);
    expect(cmd).not.toMatch(/SPATIUMDDI_VERSION=\S+ docker/);
  });
});

describe("ManualApplyModal for another release than the running one", () => {
  it.each([
    ["1.1.0", "1.1.1"],
    ["1.0.9", "1.0.10"],
    ["2026.09.04-1", "1.0.0"],
  ])("offers no command for %s on %s (#7185)", (tag, installed) => {
    renderDialog(tag, installed);
    expect(document.querySelectorAll("pre")).toHaveLength(0);
    const text = document.body.textContent ?? "";
    expect(text).toContain("Database changes only go forward");
    expect(text).toContain("the database of that release");
    expect(text).toContain("Going back to the release before");
    expect(text).toContain("docs/deployment/DOCKER.md");
  });

  it.each(["dev", "0.0.0-nightly-20261201+abc1234", "latest", ""])(
    'does not call a release older than the unknown version "%s"',
    (installed) => {
      renderDialog("1.0.0", installed);
      expect(document.querySelectorAll("pre")).toHaveLength(2);
      expect(document.body.textContent).not.toContain("only go forward");
    },
  );
});
