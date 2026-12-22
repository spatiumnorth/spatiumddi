/**
 * @vitest-environment jsdom
 *
 * No signed-in page is drawn before the console knows whether the user is a
 * tenant user (#5977): a control the API refuses them must not show enabled
 * and then turn off.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

let ready = false;
vi.mock("@/hooks/useAuth", () => ({
  useAuth: () => ({ isAuthenticated: true, bootstrapping: false }),
}));
vi.mock("@/hooks/useTenantUser", () => ({
  useTenantUserState: () => ({ tenantUser: false, ready }),
}));
vi.mock("@/hooks/usePublicSettings", async () => ({
  ...(await vi.importActual<object>("@/hooks/usePublicSettings")),
  useBrandDocumentTitle: () => undefined,
}));
vi.mock("@/components/layout/AppLayout", () => ({
  AppLayout: () => <div data-testid="app-chrome" />,
}));

const { default: App } = await import("./App");

afterEach(() => {
  cleanup();
  ready = false;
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
