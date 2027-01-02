/**
 * @vitest-environment jsdom
 *
 * No signed-in page is drawn before the console knows whether the user is a
 * tenant user (#5977): a control the API refuses them must not show enabled
 * and then turn off.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter, Outlet } from "react-router-dom";

let ready = false;
let tenantUser = false;
vi.mock("@/hooks/useAuth", () => ({
  useAuth: () => ({ isAuthenticated: true, bootstrapping: false }),
}));
vi.mock("@/hooks/useTenantUser", () => ({
  useTenantUserState: () => ({ tenantUser, ready }),
}));
vi.mock("@/pages/DashboardPage", () => ({
  DashboardPage: () => <div data-testid="dashboard" />,
}));
vi.mock("@/pages/ipam/IPAMPage", () => ({
  IPAMPage: () => <div data-testid="ipam" />,
}));
vi.mock("@/hooks/usePublicSettings", async () => ({
  ...(await vi.importActual<object>("@/hooks/usePublicSettings")),
  useBrandDocumentTitle: () => undefined,
}));
vi.mock("@/components/layout/AppLayout", () => ({
  AppLayout: () => (
    <div data-testid="app-chrome">
      <Outlet />
    </div>
  ),
}));

const { default: App } = await import("./App");

afterEach(() => {
  cleanup();
  ready = false;
  tenantUser = false;
});

const renderIpam = () =>
  render(
    <MemoryRouter initialEntries={["/ipam"]}>
      <App />
    </MemoryRouter>,
  );

describe("ProtectedRoute waits for the tenant answer (#5977)", () => {
  it("draws no page while the answer is unknown", () => {
    renderIpam();
    expect(screen.queryByTestId("app-chrome")).toBeNull();
  });

  it("draws the console once it is known", () => {
    ready = true;
    renderIpam();
    expect(screen.getByTestId("app-chrome")).toBeTruthy();
  });
});

// A sign-in lands on /dashboard, whose panels read what the API refuses a
// tenant user, each refusal a `denied` audit row (#6316).
describe("the dashboard route (#6316)", () => {
  const renderDashboard = () =>
    render(
      <MemoryRouter initialEntries={["/dashboard"]}>
        <App />
      </MemoryRouter>,
    );

  it("sends a tenant user to IPAM without drawing the dashboard", async () => {
    ready = true;
    tenantUser = true;
    renderDashboard();
    expect(await screen.findByTestId("ipam")).toBeTruthy();
    expect(screen.queryByTestId("dashboard")).toBeNull();
  });

  it("draws it for anyone else", async () => {
    ready = true;
    renderDashboard();
    expect(await screen.findByTestId("dashboard")).toBeTruthy();
  });
});
