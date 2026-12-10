/**
 * @vitest-environment jsdom
 *
 * #5303 — the ACME account's EAB key ID and HMAC belong to the CA they were
 * issued by. Pointing the dialog at another directory empties them, going
 * back restores the saved key ID, and the same directory spelled differently
 * is not a change. Edits that never cross the saved CA keep what was typed.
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

const PROD = "https://acme-v02.api.letsencrypt.org/directory";

const acme = vi.hoisted(() => ({ account: null as unknown }));
vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  applianceTlsApi: { list: vi.fn().mockResolvedValue([]) },
  applianceAcmeApi: {
    listOrders: vi.fn().mockResolvedValue([]),
    getAccount: vi.fn(async () => acme.account),
  },
  applianceApi: { getInfo: vi.fn().mockResolvedValue({}) },
  applianceSystemApi: { info: vi.fn().mockResolvedValue({}) },
  versionApi: {
    get: vi.fn().mockResolvedValue({ version: "test", appliance_mode: false }),
  },
}));
vi.mock("@/hooks/usePermissions", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/hooks/usePermissions")>()),
  usePermissions: () => ({
    can: () => true,
    isSuperadmin: true,
    isLoading: false,
  }),
}));
vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ enabled: () => true }),
}));

import { CertificatesTab } from "./CertificatesTab";

afterEach(() => {
  cleanup();
  acme.account = null;
});

async function openDialog() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <CertificatesTab />
    </QueryClientProvider>,
  );
  fireEvent.click(await screen.findByText("Issue via Let's Encrypt"));
  return {
    dir: screen.getByLabelText(/ACME directory URL/) as HTMLInputElement,
    kid: screen.getByLabelText("EAB key ID") as HTMLInputElement,
    hmac: screen.getByLabelText("EAB HMAC (base64url)") as HTMLInputElement,
  };
}

const typeIn = (el: HTMLInputElement, value: string) =>
  fireEvent.change(el, { target: { value } });

describe("ACME dialog EAB fields on a directory change (#5303)", () => {
  it("empties them for another CA and restores the key ID on return", async () => {
    acme.account = {
      id: "a",
      directory_url: PROD,
      account_url: null,
      email: null,
      eab_kid: "old-kid",
      eab_hmac_set: true,
    };
    const { kid, hmac } = await openDialog();
    await waitFor(() => expect(kid.value).toBe("old-kid"));
    expect(hmac.placeholder).toContain("set");

    fireEvent.click(screen.getByText("Let's Encrypt (staging)"));
    expect(kid.value).toBe("");
    expect(hmac.placeholder).toBe("");
    expect(
      screen.getByText(/Changing the directory drops the stored EAB values/),
    ).toBeTruthy();

    fireEvent.click(screen.getByText("Let's Encrypt (production)"));
    expect(kid.value).toBe("old-kid");
  });

  it("keeps them when the saved directory is only spelled differently", async () => {
    acme.account = {
      id: "a",
      directory_url: PROD,
      account_url: null,
      email: null,
      eab_kid: "old-kid",
      eab_hmac_set: true,
    };
    const { dir, kid, hmac } = await openDialog();
    await waitFor(() => expect(kid.value).toBe("old-kid"));
    typeIn(dir, "https://ACME-V02.api.letsencrypt.org/directory/");
    expect(kid.value).toBe("old-kid");
    expect(hmac.placeholder).toContain("set");
  });

  it("keeps what was typed while editing within the new CA", async () => {
    acme.account = {
      id: "a",
      directory_url: PROD,
      account_url: null,
      email: null,
      eab_kid: "old-kid",
      eab_hmac_set: true,
    };
    const { dir, kid, hmac } = await openDialog();
    await waitFor(() => expect(kid.value).toBe("old-kid"));
    typeIn(dir, "https://acme.zerossl.example/v2/DV9");
    typeIn(kid, "new-kid");
    typeIn(hmac, "bmV3");
    typeIn(dir, "https://acme.zerossl.example/v2/DV90");
    expect(kid.value).toBe("new-kid");
    expect(hmac.value).toBe("bmV3");
  });

  it("never clears a first account's EAB fields", async () => {
    const { kid, hmac } = await openDialog();
    typeIn(kid, "kid");
    typeIn(hmac, "c2VjcmV0");
    fireEvent.click(screen.getByText("Let's Encrypt (staging)"));
    expect(kid.value).toBe("kid");
    expect(hmac.value).toBe("c2VjcmV0");
  });
});
