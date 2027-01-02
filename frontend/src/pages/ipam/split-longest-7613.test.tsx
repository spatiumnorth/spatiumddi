/**
 * @vitest-environment jsdom
 *
 * Split offers no length that its preview refuses (#7613).
 */
import { afterEach, expect, it } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { Subnet } from "@/lib/api";

import { SplitSubnetModal } from "./SubnetOpsModals";

afterEach(cleanup);

it.each([
  ["2001:db8::/120", "127", "/121 to /126"],
  ["2001:db8::/120", "128", "/121 to /126"],
  ["192.0.2.0/29", "31", "/30 to /30"],
  ["192.0.2.0/29", "32", "/30 to /30"],
])("%s into /%s is not offered", (network, typed, range) => {
  render(
    <QueryClientProvider client={new QueryClient()}>
      <SplitSubnetModal
        subnet={{ id: "s1", network } as Subnet}
        onClose={() => {}}
      />
    </QueryClientProvider>,
  );
  fireEvent.change(screen.getByLabelText("New child prefix length"), {
    target: { value: typed },
  });
  const preview = screen.getByRole("button", {
    name: "Preview",
  }) as HTMLButtonElement;
  expect(preview.disabled).toBe(true);
  expect(screen.getByRole("alert").textContent).toContain(range);
});
