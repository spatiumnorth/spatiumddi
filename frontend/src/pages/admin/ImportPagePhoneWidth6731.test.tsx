/**
 * @vitest-environment jsdom
 *
 * #6731: below `md` the importer list folds away behind a button above the
 * importer; from `md` up it stays the pane beside it.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from "@testing-library/react";

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ enabled: () => true, ready: true }),
}));
vi.mock("./DHCPImportPage", () => ({
  DHCPImportPage: () => <p>dhcp importer</p>,
}));
vi.mock("./DNSImportPage", () => ({
  DNSImportPage: () => <p>dns importer</p>,
}));
vi.mock("./NetBoxImportPage", () => ({ NetBoxImportPage: () => null }));
vi.mock("./CutoverPage", () => ({ CutoverPage: () => null }));
vi.mock("./DDIMirrorPage", () => ({ DDIMirrorPage: () => null }));

const { ImportPage } = await import("./ImportPage");

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  window.sessionStorage.clear();
});

function atWidth(phone: boolean) {
  vi.stubGlobal("matchMedia", (query: string) => ({
    matches: query === "not all and (min-width: 768px)" ? phone : !phone,
    addEventListener: () => {},
    removeEventListener: () => {},
  }));
  render(<ImportPage />);
}

const toggle = () => screen.getByRole("button", { name: /^Importer:/ });

describe("Import at phone width (#6731)", () => {
  it("folds the list away, and a pick closes it and moves focus", () => {
    atWidth(true);
    expect(toggle().textContent).toBe("Importer: DHCP");
    expect(screen.queryByRole("navigation")).toBeNull();
    expect(screen.getByText("dhcp importer")).toBeTruthy();

    fireEvent.click(toggle());
    const nav = screen.getByRole("navigation");
    fireEvent.click(within(nav).getByRole("button", { name: /^DNS/ }));

    expect(screen.queryByRole("navigation")).toBeNull();
    expect(toggle().textContent).toBe("Importer: DNS");
    const region = screen.getByRole("region", { name: "DNS" });
    expect(within(region).getByText("dns importer")).toBeTruthy();
    expect(document.activeElement).toBe(region);
  });

  it("keeps the list beside the importer on a wide screen", () => {
    atWidth(false);
    expect(screen.queryByRole("button", { name: /^Importer:/ })).toBeNull();
    expect(screen.getByRole("navigation")).toBeTruthy();
    expect(
      screen.getByRole("separator", { name: "Resize importer list" }),
    ).toBeTruthy();
  });
});
