// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, expect, it, vi } from "vitest";

import { Header } from "./Header";

vi.mock("@/hooks/useAuth", () => ({
  useAuth: () => ({ logout: vi.fn() }),
}));
vi.mock("@/hooks/useTheme", () => ({
  useTheme: () => ({ theme: "dark", toggleTheme: vi.fn() }),
}));
vi.mock("@/components/GlobalSearch", () => ({ GlobalSearch: () => null }));
vi.mock("@/components/KeyboardShortcutsOverlay", () => ({
  KeyboardShortcutsHelp: () => null,
}));

afterEach(cleanup);

it("names Sign out without its words (#7601)", () => {
  render(
    <MemoryRouter>
      <Header />
    </MemoryRouter>,
  );
  const button = screen.getByRole("button", { name: "Sign out" });
  // On a narrow window the words are display:none, so the name and the
  // tooltip have to stand on the button itself.
  expect(button.getAttribute("aria-label")).toBe("Sign out");
  expect(button.getAttribute("title")).toBe("Sign out");
});
