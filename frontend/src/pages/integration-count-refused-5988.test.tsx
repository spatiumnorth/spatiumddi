/**
 * @vitest-environment jsdom
 *
 * An integration page whose list read is refused does not say "0 configured"
 * (#5988).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { ComponentType } from "react";

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const refused = () =>
    Promise.reject(
      Object.assign(new Error("forbidden"), {
        isAxiosError: true,
        response: { status: 403, data: { detail: "Permission denied" } },
      }),
    );
  const stubs = Object.fromEntries(
    Object.entries(actual)
      .filter(([name, v]) => name.endsWith("Api") && typeof v === "object")
      .map(([name]) => [
        name,
        new Proxy(
          {},
          {
            get: (_t, method) =>
              typeof method === "symbol"
                ? undefined
                : name === "authApi" && method === "myPermissions"
                  ? async () => ({ is_superadmin: false, grants: [] })
                  : refused,
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

afterEach(cleanup);

const pages: [string, () => Promise<ComponentType>][] = [
  ["vSphere", async () => (await import("./vsphere/VspherePage")).VspherePage],
  ["PAN-OS", async () => (await import("./panos/PanosPage")).PanosPage],
  ["Meraki", async () => (await import("./meraki/MerakiPage")).MerakiPage],
  ["UniFi", async () => (await import("./unifi/UnifiPage")).UnifiPage],
  [
    "Tailscale",
    async () => (await import("./tailscale/TailscalePage")).TailscalePage,
  ],
  [
    "OPNsense",
    async () => (await import("./opnsense/OpnsensePage")).OpnsensePage,
  ],
  ["Docker", async () => (await import("./docker/DockerPage")).DockerPage],
  [
    "Kubernetes",
    async () => (await import("./kubernetes/KubernetesPage")).KubernetesPage,
  ],
  ["NetBird", async () => (await import("./netbird/NetbirdPage")).NetbirdPage],
  [
    "FortiGate",
    async () => (await import("./fortinet/FortinetPage")).FortinetPage,
  ],
  ["Proxmox", async () => (await import("./proxmox/ProxmoxPage")).ProxmoxPage],
  ["Cloud", async () => (await import("./cloud/CloudPage")).CloudPage],
  [
    "Firewall feeds",
    async () =>
      (await import("./firewall_feeds/FirewallFeedsPage")).FirewallFeedsPage,
  ],
];

describe("integration page heading over a refused list (#5988)", () => {
  it.each(pages)("%s draws no count", async (_name, load) => {
    const Page = await load();
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <Page />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(await screen.findByText("count unavailable")).toBeTruthy();
    expect(screen.queryByText(/^0 .*configured$/)).toBeNull();
  });
});
