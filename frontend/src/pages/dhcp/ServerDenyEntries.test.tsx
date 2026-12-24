/**
 * @vitest-environment jsdom
 *
 * Deny entries added on a Windows server are listed read-only, and a server
 * that could not be read says so rather than looking empty (#6180).
 */
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";

import { ServerDenyEntries } from "./ServerDenyEntries";

afterEach(cleanup);

const server = {
  server_id: "a",
  server_name: "dhcp1",
  read_at: "2026-12-22T00:00:00Z",
  enabled: true,
  error: null,
  entries: [
    {
      mac_address: "0a:00:00:00:00:99",
      description: "old printer",
      also_blocked: true,
    },
  ],
};

describe("ServerDenyEntries", () => {
  it("lists the entries and flags one that is also blocked", () => {
    render(<ServerDenyEntries servers={[server]} error={null} />);
    expect(screen.getByText("0a:00:00:00:00:99")).toBeTruthy();
    expect(screen.getByText("old printer")).toBeTruthy();
    expect(screen.getByText(/Removing the block leaves/)).toBeTruthy();
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("does not call a server it never read empty", () => {
    render(
      <ServerDenyEntries
        servers={[
          {
            ...server,
            read_at: null,
            enabled: null,
            error: "timed out",
            entries: [],
          },
        ]}
        error={null}
      />,
    );
    expect(screen.getByText(/not read yet/)).toBeTruthy();
    expect(screen.getByText(/timed out/)).toBeTruthy();
    expect(screen.queryByText("No other entries.")).toBeNull();
  });

  it("shows nothing for a group with no Windows server", () => {
    const { container } = render(
      <ServerDenyEntries servers={[]} error={null} />,
    );
    expect(container.innerHTML).toBe("");
  });
});
