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

import { CertificatesStorePage } from "./CertificatesStorePage";

afterEach(cleanup);

describe("CertificatesStorePage", () => {
  it("hosts the certificate store under a Certificates heading", () => {
    render(<CertificatesStorePage />);
    expect(screen.getByRole("heading", { name: "Certificates" })).toBeTruthy();
    expect(screen.getByText("store-content")).toBeTruthy();
  });
});
