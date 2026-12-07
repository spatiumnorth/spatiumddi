/**
 * @vitest-environment jsdom
 *
 * #5372 — Fleet's Web UI Certificate card names Let's Encrypt among the
 * Certificates page's actions only while the ACME module is on (#5070).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const acme = vi.hoisted(() => ({ on: true }));
vi.mock("@/hooks/useModuleOn", () => ({
  useModuleOn: (id: string) =>
    id === "security.certificates" ? acme.on : true,
}));
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  applianceTlsApi: { list: vi.fn().mockResolvedValue([]) },
}));

import { WebUiCertificateCard } from "./WebUiCertificateCard";

afterEach(() => {
  cleanup();
  acme.on = true;
});

function renderCard() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <WebUiCertificateCard />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("WebUiCertificateCard (#5372)", () => {
  it.each([true, false])("module on=%s", async (on) => {
    acme.on = on;
    renderCard();
    await screen.findByText("No certificate is active.");
    expect(document.body.textContent?.includes("Let's Encrypt")).toBe(on);
    expect(
      screen.getByRole("link", { name: "Certificates" }).getAttribute("href"),
    ).toBe("/admin/certificates");
  });
});
