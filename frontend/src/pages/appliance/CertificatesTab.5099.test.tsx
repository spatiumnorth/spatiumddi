/**
 * @vitest-environment jsdom
 *
 * #5099 — the certificate section tells a reader to upload, generate a CSR
 * or issue a certificate only when the reader may: Generate CSR, Upload
 * certificate and Issue via Let's Encrypt take write on the certificate
 * store (or admin on the appliance). That covers the intro, the empty
 * state and the stored note on the certificate the appliance makes at
 * first boot.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const certs = vi.hoisted(() => [] as Array<Record<string, unknown>>);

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
    list: vi.fn(async () => certs.slice()),
    activate: vi.fn(),
    remove: vi.fn(),
    upload: vi.fn(),
    importSignedCert: vi.fn(),
  },
  applianceAcmeApi: {
    listOrders: vi.fn().mockResolvedValue([]),
    getAccount: vi.fn().mockResolvedValue(null),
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
const modules = vi.hoisted(() => ({ acme: true }));
vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({
    ready: true,
    enabled: (id: string) =>
      id === "security.certificates" ? modules.acme : true,
  }),
}));

import { CertificatesTab } from "./CertificatesTab";
import { certNoteForReader } from "./certNote";

const SELF_SIGNED_NOTE =
  "Adopted from the appliance TLS Secret on first api start — this is the cert the OS wrote at first boot, kept so the appliance presents one cert identity across the whole boot. Replace it with an uploaded cert, a CSR-signed cert, or a Let's Encrypt cert via Appliance → Fleet → Web UI Certificate.";

// Sentences that tell the reader to use a store write.
const INSTRUCTION =
  /(^|[.—:] *)(Upload a PEM|Use the buttons above|Replace (it )?with|re-issue or re-upload)/;
const WHO = "A user with write permission on the TLS certificate store can";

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
  modules.acme = true;
  certs.length = 0;
});

async function renderTab(isApplianceHost: boolean, rows: typeof certs) {
  appliance.mode = isApplianceHost;
  certs.length = 0;
  certs.push(...rows);
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <CertificatesTab />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  await waitFor(() =>
    expect(screen.getByText("Upload certificate")).toBeTruthy(),
  );
  await waitFor(() =>
    expect(document.body.textContent).toMatch(
      rows.length ? new RegExp(String(rows[0].name)) : /No certificates yet/,
    ),
  );
  // The intro words itself by the host once /version answers.
  await waitFor(() =>
    expect(
      screen.getByText(
        isApplianceHost ? "Web UI Certificate" : "TLS certificates",
      ),
    ).toBeTruthy(),
  );
  return document.body.textContent ?? "";
}

const ADOPTED = {
  id: "9",
  name: "self-signed-default",
  source: "self_signed",
  is_active: true,
  pending: false,
  subject_cn: "appliance",
  sans: [],
  issuer_cn: "appliance",
  fingerprint_sha256: "ef",
  valid_from: "2026-01-01T00:00:00Z",
  valid_to: "2099-01-01T00:00:00Z",
  notes: SELF_SIGNED_NOTE,
};

describe("certificate section copy follows the store write gate (#5099)", () => {
  for (const host of [true, false]) {
    it(`a reader is not told to upload or generate (${host ? "appliance" : "off-appliance"}, empty store)`, async () => {
      grants.current = new Set(["read:certificate_store", "read:appliance"]);
      const text = await renderTab(host, []);
      expect(
        screen.getByText("Upload certificate").closest("button")!.disabled,
      ).toBe(true);
      for (const p of Array.from(document.querySelectorAll("p"))) {
        expect(p.textContent ?? "").not.toMatch(INSTRUCTION);
      }
      expect(text).toContain(WHO);
    });

    it(`a store writer keeps the instructions (${host ? "appliance" : "off-appliance"}, empty store)`, async () => {
      grants.current = new Set(["write:certificate_store"]);
      const text = await renderTab(host, []);
      expect(text).toContain("Use the buttons above");
      expect(text).toMatch(/Upload a PEM cert/);
      expect(text).not.toContain(WHO);
    });
  }

  it("rewords the first-boot certificate's stored note for a reader", async () => {
    grants.current = new Set(["read:certificate_store", "read:appliance"]);
    await renderTab(true, [ADOPTED]);
    for (const p of Array.from(document.querySelectorAll("p"))) {
      expect(p.textContent ?? "").not.toMatch(INSTRUCTION);
    }
    expect(document.body.textContent).toContain(
      `${WHO} replace it with an uploaded cert`,
    );
  });

  it("shows the stored note unchanged to a store writer", async () => {
    grants.current = new Set(["write:certificate_store"]);
    await renderTab(true, [ADOPTED]);
    expect(document.body.textContent).toContain(SELF_SIGNED_NOTE);
  });
});

describe("stored note and the Certificates module (#5372)", () => {
  it("names Let's Encrypt with the module on, drops it with the module off", async () => {
    await renderTab(true, [ADOPTED]);
    expect(document.body.textContent).toContain("Let's Encrypt cert");
    cleanup();
    modules.acme = false;
    await renderTab(true, [ADOPTED]);
    const note = Array.from(document.querySelectorAll("p")).find((p) =>
      (p.textContent ?? "").startsWith("Adopted from"),
    )!;
    expect(note.textContent).not.toContain("Let's Encrypt");
    expect(note.textContent).toContain(
      "Replace it with an uploaded cert or a CSR-signed cert via",
    );
  });

  it("drops it for a reader too, and leaves other notes alone", () => {
    const r = certNoteForReader(SELF_SIGNED_NOTE, false, false);
    expect(r).not.toContain("Let's Encrypt");
    expect(r).toContain(
      "replace it with an uploaded cert or a CSR-signed cert",
    );
    expect(certNoteForReader("an operator's own note", true, false)).toBe(
      "an operator's own note",
    );
  });
});

describe("certNoteForReader (#5099)", () => {
  it("rewords every note bootstrap.py writes, and nothing else", () => {
    const generated =
      "Auto-generated on first boot. Replace with an uploaded cert, a CSR-signed cert, or a Let's Encrypt cert via Appliance → Fleet → Web UI Certificate.";
    const ca =
      "Adopted from the appliance TLS Secret, which held a CA-issued cert (issuer: R11) with no matching database row — most likely a factory reset or a restore into an empty schema. Recorded as operator-owned so nothing auto-replaces it. It will NOT auto-renew: re-issue or re-upload it via Appliance → Fleet → Web UI Certificate before it expires.";
    // #5373: the wording #5319 gave the adopted self-signed note's tail.
    const adoptedNow =
      "Adopted from the appliance TLS Secret on first api start — this is the cert the OS wrote at first boot, kept so the appliance presents one cert identity across the whole boot. Replace it with an uploaded cert, a CSR-signed cert, or a Let's Encrypt cert on the Administration → Certificates page.";
    const caNow =
      "It will NOT auto-renew: re-issue or re-upload it on the Administration → Certificates page before it expires.";
    for (const n of [SELF_SIGNED_NOTE, generated, ca, adoptedNow, caNow]) {
      expect(certNoteForReader(n, true)).toBe(n);
      const r = certNoteForReader(n, false);
      expect(r).not.toMatch(INSTRUCTION);
      expect(r.toLowerCase()).toContain(WHO.toLowerCase());
    }
    expect(certNoteForReader("an operator's own note", false)).toBe(
      "an operator's own note",
    );
  });
});
