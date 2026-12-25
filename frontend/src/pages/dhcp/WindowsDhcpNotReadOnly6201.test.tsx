/**
 * @vitest-environment jsdom
 *
 * A Windows DHCP server is written to as scopes are saved, so nothing the
 * operator reads about it may call it read-only (#6201). The API's
 * ``is_read_only`` stays true: it means "no config push".
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { ReactNode } from "react";
import type { DHCPServer } from "@/lib/api";

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const pending = () => new Promise(() => {});
  const stubs = Object.fromEntries(
    Object.entries(actual)
      .filter(([name, v]) => name.endsWith("Api") && typeof v === "object")
      .map(([name]) => [name, new Proxy({}, { get: () => pending })]),
  );
  return { ...actual, ...stubs };
});

const { CreateServerModal } = await import("./CreateServerModal");
const { ServerDetailView } = await import("./DHCPPage");
const { ServerDetailModal } = await import("./ServerDetailModal");

afterEach(cleanup);

const WINDOWS = {
  id: "s1",
  name: "win-dhcp1",
  description: "",
  driver: "windows_dhcp",
  host: "dhcp1.corp.example",
  port: 67,
  status: "active",
  server_group_id: null,
  is_agentless: true,
  is_read_only: true,
  has_credentials: false,
} as unknown as DHCPServer;

function show(ui: ReactNode) {
  render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
  return () => document.body.textContent ?? "";
}

describe("a Windows DHCP server is not called read-only", () => {
  it("in the Add form", () => {
    const text = show(<CreateServerModal onClose={() => {}} />);
    fireEvent.change(screen.getByLabelText("Driver"), {
      target: { value: "windows_dhcp" },
    });
    expect(
      screen.getByRole("option", { name: /Windows DHCP/ }).textContent,
    ).toBe("Windows DHCP (WinRM)");
    expect(text()).toContain("it also writes to it");
    expect(text()).not.toMatch(/Path A|stays in Windows Server/);
    expect(text()).toContain(
      'Add-LocalGroupMember -Group "DHCP Administrators"',
    );
  });

  it("on the server page", () => {
    const text = show(
      <ServerDetailView
        server={WINDOWS}
        group={null}
        onEdit={() => {}}
        onDelete={() => {}}
      />,
    );
    expect(text()).toContain("changes this Windows DHCP server at once");
    expect(text()).not.toContain("Source of truth lives on the DC");
  });

  it("in the server inspector", () => {
    const text = show(
      <ServerDetailModal server={WINDOWS} onClose={() => {}} />,
    );
    expect(text()).toContain("agentless");
    expect(text()).not.toContain("read-only");
  });
});
