/**
 * @vitest-environment jsdom
 *
 * #5220: the enrolment QR's "Server + token" / "Token only" switch told the
 * chosen mode by its background alone. Each button now carries aria-pressed.
 */

import { afterEach, describe, expect, it } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

import type { ApiTokenCreated } from "@/lib/api";
import { RevealTokenModal } from "./ApiTokensPage";

const TOKEN = {
  id: "tok-1",
  name: "ci-runner",
  prefix: "sddi_abcde",
  token: "sddi_abcdefghijklmnop",
} as unknown as ApiTokenCreated;

afterEach(cleanup);

describe("enrolment QR mode switch (#5220)", () => {
  it("reports which mode is chosen", () => {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <RevealTokenModal token={TOKEN} onClose={() => {}} />
      </QueryClientProvider>,
    );
    fireEvent.click(screen.getByText(/Show enrolment QR code/));
    const enrol = screen.getByRole("button", { name: "Server + token" });
    const token = screen.getByRole("button", { name: "Token only" });
    expect(enrol.getAttribute("aria-pressed")).toBe("true");
    expect(token.getAttribute("aria-pressed")).toBe("false");
    fireEvent.click(token);
    expect(enrol.getAttribute("aria-pressed")).toBe("false");
    expect(token.getAttribute("aria-pressed")).toBe("true");
  });
});
