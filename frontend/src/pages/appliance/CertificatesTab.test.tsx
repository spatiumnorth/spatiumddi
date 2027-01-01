/**
 * @vitest-environment jsdom
 *
 * #3061 — the certificate store is reachable on Docker Compose / Kubernetes
 * too. Off-appliance it lists, uploads and issues, but never offers to
 * activate a cert as the Web UI certificate.
 *
 * #3067 — the controls follow the store's own permission, and activation
 * follows `admin` on `appliance`. Which install this is comes from the
 * public `/version`, never from `/appliance/info`, which a store-only
 * caller is refused.
 *
 * #3419: a CSR-pending row's Paste signed cert, disabled by that gate,
 * dims as its row's Delete does.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { applianceAcmeApi, applianceTlsApi } from "@/lib/api";

const certs = vi.hoisted(() => [
  {
    id: "1",
    name: "issued-cert",
    source: "letsencrypt",
    is_active: true,
    pending: false,
    subject_cn: "dns.example.com",
    sans: ["dns.example.com"],
    issuer_cn: "R11",
    fingerprint_sha256: "ab",
    valid_from: "2026-01-01T00:00:00Z",
    valid_to: "2099-01-01T00:00:00Z",
    notes: null,
  },
  {
    id: "2",
    name: "other-cert",
    source: "uploaded",
    is_active: false,
    pending: false,
    subject_cn: "b.example.com",
    sans: [],
    issuer_cn: "CA",
    fingerprint_sha256: "cd",
    valid_from: "2026-01-01T00:00:00Z",
    valid_to: "2099-01-01T00:00:00Z",
    notes: null,
  },
]);

// What the deployment answers: `/version` (public) and the appliance's own
// `/appliance/info` + system info (read on `appliance`).
const appliance = vi.hoisted(() => ({
  mode: true,
  getInfo: vi.fn(),
  systemInfo: vi.fn(),
  version: vi.fn(),
}));
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  applianceTlsApi: {
    list: vi.fn().mockResolvedValue(certs),
    activate: vi.fn(),
    remove: vi.fn(),
    upload: vi.fn(),
    importSignedCert: vi.fn(),
  },
  applianceAcmeApi: {
    listOrders: vi.fn().mockResolvedValue([]),
    getAccount: vi.fn().mockResolvedValue(null),
    setAccount: vi.fn().mockResolvedValue({}),
    issue: vi.fn().mockResolvedValue({}),
  },
  applianceApi: { getInfo: appliance.getInfo },
  applianceSystemApi: { info: appliance.systemInfo },
  versionApi: { get: appliance.version },
}));
// The caller's grants, as `action:resource_type` ("*" for a superadmin).
const grants = vi.hoisted(() => ({ current: new Set<string>(["*"]) }));
vi.mock("@/hooks/usePermissions", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/hooks/usePermissions")>()),
  usePermissions: () => ({
    can: (action: string, rtype: string) =>
      grants.current.has("*") ||
      grants.current.has(`${action}:${rtype}`) ||
      grants.current.has(`admin:${rtype}`),
    isSuperadmin: grants.current.has("*"),
    isLoading: false,
  }),
}));
const acmeModule = vi.hoisted(() => ({ on: true }));
vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ enabled: () => acmeModule.on }),
}));

import { MemoryRouter } from "react-router-dom";
import { CertificatesTab } from "./CertificatesTab";

beforeEach(() => {
  appliance.version.mockImplementation(async () => ({
    version: "test",
    appliance_mode: appliance.mode,
  }));
  appliance.getInfo.mockResolvedValue({ appliance_mode: appliance.mode });
  appliance.systemInfo.mockResolvedValue({});
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  grants.current = new Set(["*"]);
  acmeModule.on = true;
});

const WEB_UI = "Use it as this appliance's Web UI certificate";

function renderTab(isApplianceHost: boolean) {
  appliance.mode = isApplianceHost;
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <CertificatesTab />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("CertificatesTab off-appliance", () => {
  it("lists certs, offers upload + ACME, hides activation", async () => {
    renderTab(false);
    await screen.findByText("issued-cert");
    expect(screen.getByText("other-cert")).toBeTruthy();
    expect(screen.getByText("TLS certificates")).toBeTruthy();
    expect(screen.getByText("Upload certificate")).toBeTruthy();
    expect(screen.getByText("Issue via Let's Encrypt")).toBeTruthy();
    expect(screen.queryByText("Activate")).toBeNull();
    expect(screen.queryByText("Active")).toBeNull();
    // An ACME-issued row is deletable: nothing is serving it.
    const del = screen.getAllByText("Delete")[0].closest("button")!;
    expect(del.disabled).toBe(false);
    fireEvent.click(screen.getByText("Upload certificate"));
    await screen.findByText("Private key PEM");
    expect(screen.queryByRole("checkbox", { name: WEB_UI })).toBeNull();
  });

  it("keeps activation on an appliance host", async () => {
    renderTab(true);
    await screen.findByText("issued-cert");
    expect(screen.getByText("Web UI Certificate")).toBeTruthy();
    expect(screen.getByText("Activate")).toBeTruthy();
    expect(screen.getByText("Active")).toBeTruthy();
    fireEvent.click(screen.getByText("Upload certificate"));
    screen.getByRole("checkbox", { name: WEB_UI });
  });
});

describe("Web UI certificate only when asked for (#6426)", () => {
  async function submitUpload(tick: boolean) {
    renderTab(true);
    await screen.findByText("issued-cert");
    fireEvent.click(screen.getByText("Upload certificate"));
    await screen.findByText("Private key PEM");
    const box = screen.getByRole<HTMLInputElement>("checkbox", {
      name: WEB_UI,
    });
    expect(box.checked).toBe(false);
    if (tick) fireEvent.click(box);
    fireEvent.submit(box.closest("form")!);
    await waitFor(() => expect(applianceTlsApi.upload).toHaveBeenCalled());
    return vi.mocked(applianceTlsApi.upload).mock.calls[0][0];
  }

  it("uploads without activating unless the box is ticked", async () => {
    expect((await submitUpload(false)).activate).toBe(false);
  });

  it("activates an upload when the box is ticked", async () => {
    expect((await submitUpload(true)).activate).toBe(true);
  });

  it("imports a signed cert without activating", async () => {
    vi.mocked(applianceTlsApi.list).mockResolvedValueOnce([
      { ...certs[1], id: "3", name: "pending-csr", pending: true },
    ] as never);
    renderTab(true);
    await screen.findByText("pending-csr");
    fireEvent.click(screen.getByText("Paste signed cert"));
    const box = screen.getByRole<HTMLInputElement>("checkbox", {
      name: WEB_UI,
    });
    expect(box.checked).toBe(false);
    fireEvent.submit(box.closest("form")!);
    await waitFor(() =>
      expect(applianceTlsApi.importSignedCert).toHaveBeenCalledWith("3", {
        cert_pem: "",
        activate: false,
      }),
    );
  });

  it.each([false, true])(
    "orders from Let's Encrypt with activate only when ticked (%s)",
    async (tick) => {
      vi.mocked(applianceAcmeApi.getAccount).mockResolvedValue({
        directory_url: "https://acme.example/directory",
        email: null,
        eab_kid: null,
        eab_hmac_set: false,
      } as never);
      appliance.getInfo.mockResolvedValue({
        appliance_hostname: "dns.example.com",
      });
      renderTab(true);
      await screen.findByText("issued-cert");
      fireEvent.click(screen.getByText("Issue via Let's Encrypt"));
      const box = await screen.findByRole<HTMLInputElement>("checkbox", {
        name: WEB_UI,
      });
      expect(box.checked).toBe(false);
      if (tick) fireEvent.click(box);
      const request = screen.getByRole<HTMLButtonElement>("button", {
        name: "Request certificate",
      });
      await waitFor(() => expect(request.disabled).toBe(false));
      fireEvent.click(request);
      await waitFor(() => expect(applianceAcmeApi.issue).toHaveBeenCalled());
      expect(vi.mocked(applianceAcmeApi.issue).mock.calls[0][0].activate).toBe(
        tick,
      );
      // #7582: the account goes with the order, not ahead of it.
      expect(applianceAcmeApi.setAccount).not.toHaveBeenCalled();
      expect(
        vi.mocked(applianceAcmeApi.issue).mock.calls[0][0].account,
      ).toMatchObject({ directory_url: expect.stringMatching(/^https:/) });
    },
  );
});

describe("CertificatesTab permissions (#3067)", () => {
  it("lets a certificate-store admin manage the store but not activate", async () => {
    grants.current = new Set(["admin:certificate_store"]);
    renderTab(true);
    await screen.findByText("issued-cert");
    const upload = screen.getByText("Upload certificate").closest("button")!;
    expect(upload.disabled).toBe(false);
    const activate = screen.getByText("Activate").closest("button")!;
    expect(activate.disabled).toBe(true);
    expect(activate.title).toMatch(/admin permission on the appliance/);
    expect(screen.getAllByText("Delete")[1].closest("button")!.disabled).toBe(
      false,
    );
    fireEvent.click(upload);
    await screen.findByText("Private key PEM");
    expect(screen.queryByRole("checkbox", { name: WEB_UI })).toBeNull();
  });

  it("leaves a read-only caller nothing to click", async () => {
    grants.current = new Set(["read:certificate_store"]);
    renderTab(false);
    await screen.findByText("issued-cert");
    const upload = screen.getByText("Upload certificate").closest("button")!;
    expect(upload.disabled).toBe(true);
    expect(upload.title).toMatch(/certificate_store/);
    for (const del of screen.getAllByText("Delete")) {
      expect(del.closest("button")!.disabled).toBe(true);
    }
  });
});

describe("CertificatesTab on an appliance, as a store-only caller (#3067)", () => {
  // A DNS Editor: admin on certificate_store, nothing on appliance — so
  // `/appliance/info` answers 403. The page must still know it is on an
  // appliance, from `/version`.
  const refused = () =>
    Promise.reject(
      Object.assign(new Error("Request failed with status code 403"), {
        isAxiosError: true,
        response: { status: 403, data: { detail: "Forbidden" } },
      }),
    );

  it("keeps the served cert's Active badge and its Delete disabled", async () => {
    grants.current = new Set(["admin:certificate_store"]);
    appliance.getInfo.mockImplementation(refused);
    appliance.systemInfo.mockImplementation(refused);
    renderTab(true);
    await screen.findByText("issued-cert");
    await waitFor(() => expect(appliance.version).toHaveBeenCalled());
    expect(await screen.findByText("Web UI Certificate")).toBeTruthy();
    expect(screen.queryByText("TLS certificates")).toBeNull();
    expect(screen.getByText("Active")).toBeTruthy();
    const [servedDelete, otherDelete] = screen
      .getAllByText("Delete")
      .map((el) => el.closest("button")!);
    expect(servedDelete.disabled).toBe(true);
    expect(servedDelete.title).toMatch(/Activate a different certificate/);
    expect(otherDelete.disabled).toBe(false);
    // Nothing on the page needed the appliance's own info to decide that,
    // and the ACME prefill does not ask for what it would be refused.
    fireEvent.click(screen.getByText("Issue via Let's Encrypt"));
    await screen.findByText("Issue via Let's Encrypt", { selector: "h2" });
    expect(appliance.getInfo).not.toHaveBeenCalled();
    expect(appliance.systemInfo).not.toHaveBeenCalled();
  });

  it("treats an unknown deployment as an appliance", async () => {
    grants.current = new Set(["admin:certificate_store"]);
    appliance.version.mockImplementation(refused);
    renderTab(true);
    await screen.findByText("issued-cert");
    await waitFor(() => expect(appliance.version).toHaveBeenCalled());
    expect(screen.getByText("Active")).toBeTruthy();
    expect(screen.getAllByText("Delete")[0].closest("button")!.disabled).toBe(
      true,
    );
  });
});

describe("CertificatesTab View CSR dialog (#3393)", () => {
  const pending = {
    ...certs[1],
    id: "3",
    name: "pending-csr",
    pending: true,
    csr_pem:
      "-----BEGIN CERTIFICATE REQUEST-----\nabc\n-----END CERTIFICATE REQUEST-----",
  };

  async function openCsr() {
    const { applianceTlsApi } = await import("@/lib/api");
    vi.mocked(applianceTlsApi.list).mockResolvedValue([pending] as never);
    renderTab(false);
    await screen.findByText("pending-csr");
    fireEvent.click(screen.getByText("View CSR"));
    return screen.findByText("Have the signed cert? Paste it now");
  }

  afterEach(async () => {
    const { applianceTlsApi } = await import("@/lib/api");
    vi.mocked(applianceTlsApi.list).mockResolvedValue(certs as never);
  });

  it("a read-only caller can read the CSR but not open the paste form", async () => {
    grants.current = new Set(["read:certificate_store"]);
    const label = await openCsr();
    const paste = label.closest("button")!;
    expect(paste.disabled).toBe(true);
    expect(paste.title).toMatch(/certificate_store/);
    fireEvent.click(paste);
    expect(screen.queryByText(/Paste signed certificate/)).toBeNull();
    // The read half stays usable.
    expect(screen.getByText("Copy").closest("button")!.disabled).toBe(false);
    expect(
      screen.getByText("Download pending-csr.csr").closest("button")!.disabled,
    ).toBe(false);
    const { applianceTlsApi } = await import("@/lib/api");
    expect(applianceTlsApi.importSignedCert).not.toHaveBeenCalled();
  });

  it("a certificate-store writer still reaches the paste form", async () => {
    grants.current = new Set(["write:certificate_store"]);
    const label = await openCsr();
    const paste = label.closest("button")!;
    expect(paste.disabled).toBe(false);
    fireEvent.click(paste);
    await screen.findByText(/Paste signed certificate/);
  });
});

describe("CertificatesTab, a CSR-pending row's Paste signed cert (#3419)", () => {
  // A row as POST /appliance/tls/csr leaves it: a key, a CSR, no cert yet.
  const pending = {
    ...certs[1],
    id: "3",
    name: "pending-csr",
    source: "csr",
    pending: true,
    issuer_cn: null,
    fingerprint_sha256: null,
    valid_from: null,
    valid_to: null,
  };
  const dimmed = ["disabled:cursor-not-allowed", "disabled:opacity-50"];
  const list = applianceTlsApi.list as unknown as ReturnType<typeof vi.fn>;

  beforeEach(() => {
    list.mockResolvedValue([...certs, pending]);
  });
  afterEach(() => {
    list.mockResolvedValue(certs);
  });

  it("dims when disabled, as the row's Delete does", async () => {
    grants.current = new Set(["read:certificate_store"]);
    renderTab(true);
    await screen.findByText("pending-csr");
    const paste = screen.getByText("Paste signed cert").closest("button")!;
    expect(paste.disabled).toBe(true);
    expect(paste.title).toMatch(/certificate_store/);
    // Its neighbour on the same row, disabled by the store's delete gate.
    const deletes = screen
      .getAllByText("Delete")
      .map((el) => el.closest("button")!);
    const rowDelete = deletes[deletes.length - 1];
    expect(rowDelete.disabled).toBe(true);
    for (const cls of dimmed) {
      expect(rowDelete.classList.contains(cls)).toBe(true);
      expect(paste.classList.contains(cls)).toBe(true);
    }
  });

  it("stays enabled for a caller who may write the store", async () => {
    grants.current = new Set(["write:certificate_store"]);
    renderTab(true);
    await screen.findByText("pending-csr");
    const paste = screen.getByText("Paste signed cert").closest("button")!;
    expect(paste.disabled).toBe(false);
  });
});

describe("CertificatesTab Let's Encrypt offer (#5070)", () => {
  const WHERE =
    /Features & Integrations → Certificates \(ACME \/ Let's Encrypt\)/;

  it.each([true, false])(
    "module off: no button, links the Features toggle (appliance=%s)",
    async (isAppliance) => {
      acmeModule.on = false;
      renderTab(isAppliance);
      await screen.findByText("issued-cert");
      expect(screen.queryByText("Issue via Let's Encrypt")).toBeNull();
      const link = screen.getByRole("link", { name: WHERE });
      expect(link.getAttribute("href")).toBe("/admin/features");
      expect(screen.queryByText(/or issue one with Let's Encrypt/)).toBeNull();
    },
  );

  it("module off, not a superadmin: names the toggle without a link", async () => {
    acmeModule.on = false;
    grants.current = new Set([
      "write:certificate_store",
      "read:certificate_store",
    ]);
    renderTab(false);
    await screen.findByText("issued-cert");
    expect(screen.getByText(WHERE)).toBeTruthy();
    expect(screen.queryByRole("link", { name: WHERE })).toBeNull();
    expect(screen.getByText(/a superadmin has to turn on/)).toBeTruthy();
  });

  it("module off, empty store: the empty state does not offer Let's Encrypt", async () => {
    acmeModule.on = false;
    vi.mocked(applianceTlsApi.list).mockResolvedValueOnce([]);
    renderTab(false);
    await screen.findByText("No certificates yet");
    expect(screen.queryByText(/Let's Encrypt\./)).toBeNull();
    expect(
      screen.getByText(/generate a CSR so a CA can sign one\.$/),
    ).toBeTruthy();
  });

  it.each([true, false])(
    "module on: button plus the public-domain note (appliance=%s)",
    async (isAppliance) => {
      renderTab(isAppliance);
      await screen.findByText("issued-cert");
      expect(screen.getByText("Issue via Let's Encrypt")).toBeTruthy();
      expect(
        screen.getByText(/only issues for names under a domain you own/),
      ).toBeTruthy();
      expect(screen.getByText(/sign it with your own CA/)).toBeTruthy();
      expect(screen.queryByText(/CNAME/)).toBeNull();
      expect(screen.queryByText(/Features & Integrations/)).toBeNull();
    },
  );

  it("module on, read-only reader: the note names who may generate a CSR (#5099)", async () => {
    grants.current = new Set(["read:certificate_store"]);
    renderTab(true);
    await screen.findByText("issued-cert");
    expect(screen.queryByText(/generate a CSR here and sign it/)).toBeNull();
    expect(
      screen.getByText(
        /a user with write permission on the TLS certificate store can generate a CSR here/,
      ),
    ).toBeTruthy();
  });
});

describe("CertificatesTab active certificate's Delete tooltip (#5382)", () => {
  async function servedDelete() {
    renderTab(true);
    await screen.findByText("issued-cert");
    return screen.getAllByText("Delete")[0].closest("button")!;
  }

  it("a reader who may not delete is told the permission, not to activate", async () => {
    grants.current = new Set(["read:certificate_store"]);
    const btn = await servedDelete();
    expect(btn.disabled).toBe(true);
    expect(btn.title).toMatch(/Requires delete permission/);
    expect(btn.title).not.toMatch(/Activate a different/);
  });

  it("a user who may delete is told to activate a different certificate first", async () => {
    grants.current = new Set(["admin:certificate_store"]);
    const btn = await servedDelete();
    expect(btn.disabled).toBe(true);
    expect(btn.title).toMatch(/Activate a different certificate first/);
  });
});
