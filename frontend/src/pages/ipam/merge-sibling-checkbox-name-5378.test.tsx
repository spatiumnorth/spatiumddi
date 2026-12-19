/**
 * @vitest-environment jsdom
 *
 * The Merge subnet dialog's sibling checkboxes carry an accessible name
 * that says which subnet each one picks (#5378).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { Subnet } from "@/lib/api";
import { MergeSubnetModal } from "./SubnetOpsModals";

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return { ...actual };
});

const sub = (id: string, network: string, name: string) =>
  ({ id, network, name }) as unknown as Subnet;

afterEach(cleanup);

describe("MergeSubnetModal sibling checkboxes (#5378)", () => {
  it("names each checkbox with its sibling's CIDR", async () => {
    render(
      <QueryClientProvider client={new QueryClient()}>
        <MergeSubnetModal
          subnet={sub("a", "10.9.0.0/26", "first")}
          candidateSiblings={[
            sub("c", "10.9.0.128/26", ""),
            sub("b", "10.9.0.64/26", "second"),
          ]}
          onClose={() => {}}
        />
      </QueryClientProvider>,
    );
    const b = screen.getByRole("checkbox", {
      name: /Merge with 10\.9\.0\.64\/26/,
    });
    const c = screen.getByRole("checkbox", {
      name: /Merge with 10\.9\.0\.128\/26/,
    });
    expect(b.getAttribute("aria-label")).toContain("second");
    await userEvent.click(c);
    expect((c as HTMLInputElement).checked).toBe(true);
    expect((b as HTMLInputElement).checked).toBe(false);
  });
});
