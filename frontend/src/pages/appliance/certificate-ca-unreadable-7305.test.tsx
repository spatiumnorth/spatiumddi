/**
 * @vitest-environment jsdom
 *
 * #7305: the Certificates page warns before a new certificate locks remote
 * appliances out, in the upload dialog and at Activate.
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
import {
  applianceTlsApi,
  versionApi,
  type ApplianceCertificate,
} from "@/lib/api";
import { CertificatesTab } from "./CertificatesTab";

vi.mock("@/hooks/usePermissions", async () => ({
  ...(await vi.importActual<object>("@/hooks/usePermissions")),
  usePermissions: () => ({ isSuperadmin: true, can: () => true }),
}));
vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ enabled: () => false }),
}));

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

const cert = {
  id: "c1",
  name: "spare",
  source: "uploaded",
  is_active: false,
  pending: false,
  subject_cn: "ddi.test",
  sans: [],
  issuer_cn: "ca",
  fingerprint_sha256: "ab",
  valid_from: "2026-01-01T00:00:00Z",
  valid_to: "2099-01-01T00:00:00Z",
  notes: null,
  created_at: "2026-01-01T00:00:00Z",
  activated_at: null,
} as unknown as ApplianceCertificate;

function mount(stranded: string[]) {
  vi.spyOn(versionApi, "get").mockResolvedValue({
    appliance_mode: true,
  } as never);
  vi.spyOn(applianceTlsApi, "list").mockResolvedValue([cert]);
  vi.spyOn(applianceTlsApi, "activationRisk").mockResolvedValue({
    ca_key_unreadable: stranded.length > 0,
    stranded_appliances: stranded,
  });
  const activate = vi
    .spyOn(applianceTlsApi, "activate")
    .mockResolvedValue(cert);
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <CertificatesTab />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return activate;
}

describe("unreadable appliance CA", () => {
  it("warns in the upload dialog", async () => {
    mount(["branch-dns"]);
    fireEvent.click(
      await screen.findByRole("button", { name: /Upload certificate/ }),
    );
    expect((await screen.findByRole("alert")).textContent).toContain(
      "branch-dns",
    );
  });

  it("asks before Activate, and then activates", async () => {
    const activate = mount(["branch-dns"]);
    fireEvent.click(await screen.findByRole("button", { name: "Activate" }));
    const go = await screen.findByRole("button", { name: "Activate anyway" });
    expect(activate).not.toHaveBeenCalled();
    fireEvent.click(go);
    await waitFor(() => expect(activate).toHaveBeenCalledTimes(1));
  });

  it("shows a refused Activate, in the question and on the page", async () => {
    const refusal = {
      response: { status: 409, data: { detail: "The key does not match." } },
    };
    let activate = mount(["branch-dns"]);
    activate.mockRejectedValue(refusal);
    fireEvent.click(await screen.findByRole("button", { name: "Activate" }));
    fireEvent.click(
      await screen.findByRole("button", { name: "Activate anyway" }),
    );
    expect(await screen.findByText("The key does not match.")).toBeTruthy();
    expect(
      screen.getByRole("button", { name: "Activate anyway" }),
    ).toBeTruthy();

    cleanup();
    activate = mount([]);
    activate.mockRejectedValue(refusal);
    fireEvent.click(await screen.findByRole("button", { name: "Activate" }));
    expect((await screen.findByRole("alert")).textContent).toContain(
      "The key does not match.",
    );
  });

  it("activates at once when nothing would be lost", async () => {
    const activate = mount([]);
    fireEvent.click(await screen.findByRole("button", { name: "Activate" }));
    await waitFor(() => expect(activate).toHaveBeenCalledTimes(1));
    expect(screen.queryByText("Activate anyway")).toBeNull();
  });
});
