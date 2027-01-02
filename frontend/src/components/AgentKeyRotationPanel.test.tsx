/**
 * @vitest-environment jsdom
 *
 * Changing an agent pre-shared key (#4738): an overlap with an agent still on
 * the previous key cannot be ended without ticking "End anyway".
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const status = vi.fn();
const end = vi.fn();
const open = vi.fn();

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return { ...actual, agentKeyRotationApi: { status, end, open } };
});

const { AgentKeyRotationPanel } = await import("./AgentKeyRotationPanel");

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

function show() {
  status.mockResolvedValue([
    {
      kind: "dns",
      env_var: "DNS_AGENT_KEY",
      configured: true,
      overlap_open: true,
      key_changed: true,
      opened_at: "2026-12-21T10:00:00Z",
      opened_by: "admin",
      agents: [
        { id: "1", name: "ns1", key_state: "current", last_seen_at: null },
        { id: "2", name: "ns2", key_state: "previous", last_seen_at: null },
      ],
    },
  ]);
  end.mockResolvedValue({});
  render(
    <QueryClientProvider client={new QueryClient()}>
      <AgentKeyRotationPanel />
    </QueryClientProvider>,
  );
}

describe("Agent key change", () => {
  it("shows who has not moved and ends only when forced", async () => {
    show();
    await screen.findByText(/1 of 2 agents have not reported the new key/);
    fireEvent.click(
      screen.getByRole("button", { name: /End key change\s*\(DNS\)/ }),
    );
    fireEvent.change(document.querySelector('input[type="password"]')!, {
      target: { value: "pw" },
    });
    const submit = screen.getByRole("button", {
      name: "End key change",
    }) as HTMLButtonElement;
    expect(submit.disabled).toBe(true);
    fireEvent.click(screen.getByRole("checkbox", { name: "End anyway" }));
    expect(submit.disabled).toBe(false);
    fireEvent.click(submit);
    await waitFor(() =>
      expect(end).toHaveBeenCalledWith("dns", true, "pw", undefined),
    );
  });
});
