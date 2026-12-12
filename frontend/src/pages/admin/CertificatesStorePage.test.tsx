/**
 * @vitest-environment jsdom
 *
 * #5071 — the certificate store is a top-level page, not an appliance tab.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";

vi.mock("@/pages/appliance/CertificatesTab", () => ({
  CertificatesTab: () => <div>store-content</div>,
}));

let grants = new Set<string>(["read:certificate_store"]);
let unanswered: string | null = null;
vi.mock("@/hooks/usePermissions", () => ({
  usePermissions: () => ({
    can: (a: string, r: string) => grants.has(`${a}:${r}`),
    unanswered,
  }),
}));

import { CertificatesStorePage } from "./CertificatesStorePage";

afterEach(() => {
  cleanup();
  grants = new Set(["read:certificate_store"]);
  unanswered = null;
});

describe("CertificatesStorePage", () => {
  it("hosts the certificate store under a Certificates heading", () => {
    render(<CertificatesStorePage />);
    expect(screen.getByRole("heading", { name: "Certificates" })).toBeTruthy();
    expect(screen.getByText("store-content")).toBeTruthy();
  });

  it("opens for the legacy read grant on appliance too", () => {
    grants = new Set(["read:appliance"]);
    render(<CertificatesStorePage />);
    expect(screen.getByText("store-content")).toBeTruthy();
  });

  it("refuses, rather than mounting the store, without a read grant", () => {
    grants = new Set(["read:dns_zone"]);
    render(<CertificatesStorePage />);
    expect(screen.queryByText("store-content")).toBeNull();
    expect(screen.getByRole("alert").textContent).toContain(
      "cannot read the certificate store",
    );
  });

  it("says permissions are being checked, not refused, while they load", () => {
    grants = new Set();
    unanswered = "Checking your permissions…";
    render(<CertificatesStorePage />);
    expect(screen.getByRole("alert").textContent).toBe(
      "Checking your permissions…",
    );
  });
});
