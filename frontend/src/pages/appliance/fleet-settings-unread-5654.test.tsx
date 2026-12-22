/**
 * @vitest-environment jsdom
 *
 * A Fleet section whose platform-settings read failed says so, instead of
 * "Loading … settings…" for good (#5654).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

vi.mock("@/lib/api", async (importOriginal) => {
  const orig = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...orig,
    authApi: { ...orig.authApi, me: async () => ({ is_superadmin: true }) },
    settingsApi: {
      ...orig.settingsApi,
      get: async () => {
        throw new Error("Network Error");
      },
    },
  };
});

const tabs = await Promise.all([
  import("./SNMPTab").then((m) => m.SNMPTab),
  import("./NTPTab").then((m) => m.NTPTab),
  import("./SyslogTab").then((m) => m.SyslogTab),
  import("./SSHTab").then((m) => m.SSHTab),
  import("./AptTab").then((m) => m.AptTab),
  import("./LLDPTab").then((m) => m.LLDPTab),
  import("./ResolverTab").then((m) => m.ResolverTab),
]);

afterEach(cleanup);

describe("Fleet sections, a failed settings read (#5654)", () => {
  it.each(tabs.map((T, i) => [i, T] as const))(
    "section %i",
    async (_i, Tab) => {
      const qc = new QueryClient({
        defaultOptions: { queries: { retry: false } },
      });
      render(
        <QueryClientProvider client={qc}>
          <Tab />
        </QueryClientProvider>,
      );
      expect(
        await screen.findByText(/Couldn't load the platform settings/),
      ).toBeTruthy();
      expect(screen.queryByText(/Loading .* settings/)).toBeNull();
    },
  );
});
