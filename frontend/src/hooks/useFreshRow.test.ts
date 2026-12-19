import { describe, expect, it } from "vitest";

import { listsMovedMessage } from "./useFreshRow";

// #5686: the guard covers a map (a zone's master_options) and a field that was
// empty at open, not only fields that were lists.
describe("listsMovedMessage", () => {
  const labels = {
    master_options: "Primary options",
    forwarders: "Forwarders",
  };

  it("refuses a map another client changed since open", async () => {
    const was = { master_options: { "10.0.0.1": {} } };
    const now = async () => ({
      master_options: { "10.0.0.1": { tsig_key: "k" } },
    });
    const diff = { master_options: { "10.0.0.2": { tls_hostname: "h" } } };
    expect(await listsMovedMessage(was, diff, now, labels)).toMatch(
      /Primary options changed since this dialog opened/,
    );
  });

  it("allows a map nobody changed", async () => {
    const was = { master_options: { "10.0.0.1": { tsig_key: "k" } } };
    const now = async () => ({
      master_options: { "10.0.0.1": { tsig_key: "k" } },
    });
    expect(
      await listsMovedMessage(was, { master_options: {} }, now, labels),
    ).toBeNull();
  });

  it("refuses a labelled field that was null at open and was filled since", async () => {
    const now = async () => ({ forwarders: ["1.1.1.1"] });
    expect(
      await listsMovedMessage(
        { forwarders: null },
        { forwarders: ["8.8.8.8"] },
        now,
        labels,
      ),
    ).toMatch(/Forwarders changed/);
  });
});
