/**
 * @vitest-environment jsdom
 *
 * #6487 — the request form says where a record's target will point.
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
import { MemoryRouter } from "react-router-dom";

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: { ...actual.authApi, me: async () => ({ id: "u9" }) },
    requestsApi: {
      ...actual.requestsApi,
      listPage: async () => ({ items: [], total: 0 }),
      catalog: async () => [
        {
          kind: "dns_record",
          label: "DNS record",
          description: "",
          category: "dns",
          operation: "create_dns_record",
          args_schema: {
            properties: {
              zone_id: { type: "string", "x-resource": "dns_zone" },
              record_type: { type: "string" },
              value: { type: "string" },
            },
          },
        },
      ],
      resourceOptions: async () => ({
        options: [{ id: "z1", label: "corp.example.com.", sublabel: null }],
        truncated: false,
      }),
    },
  };
});

vi.mock("@/hooks/usePermissions", () => ({
  usePermissions: () => ({ can: () => true, isSuperadmin: false }),
}));

import RequestsPage from "./RequestsPage";

afterEach(cleanup);

describe("a relative name target in the request form (#6487)", () => {
  it("says where it will point and offers the dot", async () => {
    render(
      <QueryClientProvider client={new QueryClient()}>
        <MemoryRouter>
          <RequestsPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    fireEvent.click(await screen.findByText("New request"));
    await screen.findByRole("option", { name: "DNS record" });
    fireEvent.change(screen.getByLabelText("What do you need?"), {
      target: { value: "dns_record" },
    });
    fireEvent.focus(screen.getByLabelText("Zone"));
    fireEvent.click(await screen.findByText("corp.example.com."));
    fireEvent.change(screen.getByLabelText("Record type"), {
      target: { value: "CNAME" },
    });
    const value = screen.getByLabelText("Value") as HTMLInputElement;
    fireEvent.change(value, { target: { value: "web.example.net" } });
    await waitFor(() =>
      expect(
        screen.getByText("web.example.net.corp.example.com."),
      ).toBeTruthy(),
    );
    fireEvent.click(screen.getByLabelText("Add the trailing dot to the value"));
    expect(value.value).toBe("web.example.net.");
  });
});
