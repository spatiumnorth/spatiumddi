/**
 * @vitest-environment jsdom
 *
 * #6425 — Apply template and From Template say where a host name typed
 * without its final dot points, before anything is written.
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
import type { ReactNode } from "react";
import type { DNSZone, ZoneTemplate } from "@/lib/api";

const param = (key: string, label: string, name_target: boolean) => ({
  key,
  label,
  type: "string",
  required: true,
  default: null,
  placeholder: null,
  hint: null,
  name_target,
});

const templates: ZoneTemplate[] = [
  {
    id: "active-directory",
    name: "Active Directory zone",
    category: "Directory",
    description: "d",
    record_count: 1,
    parameters: [param("dc_hostname", "Domain controller hostname", true)],
  },
  {
    id: "tls-rpt",
    name: "TLS-RPT reporting",
    category: "Mail",
    description: "d",
    record_count: 1,
    parameters: [param("rua", "Report address", false)],
  },
];

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    dnsApi: {
      ...actual.dnsApi,
      listZoneTemplates: () => Promise.resolve({ templates }),
      previewApplyTemplate: () =>
        Promise.reject(new Error("Domain controller hostname is required")),
    },
  };
});

const { ApplyTemplateModal } = await import("./ApplyTemplateModal");
const { ZoneTemplateModal } = await import("./ZoneTemplateModal");

function open(node: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={qc}>{node}</QueryClientProvider>);
}

const apply = () =>
  open(
    <ApplyTemplateModal
      groupId="g1"
      zone={{ id: "z1", name: "corp.example.com." } as DNSZone}
      onClose={() => {}}
    />,
  );

const field = () =>
  screen.getByLabelText(/Domain controller hostname/) as HTMLInputElement;

afterEach(cleanup);

describe("template host name without its final dot (#6425)", () => {
  it("Apply template says where it points and adds the dot", async () => {
    apply();
    fireEvent.click(await screen.findByText("Active Directory zone"));
    fireEvent.change(field(), { target: { value: "dc01.corp.example.com" } });

    expect(
      screen.getByText("dc01.corp.example.com.corp.example.com."),
    ).toBeTruthy();
    fireEvent.click(
      screen.getByRole("button", {
        name: "Add the trailing dot to the value",
      }),
    );
    expect(field().value).toBe("dc01.corp.example.com.");
    expect(screen.queryByText(/relative to the zone/)).toBeNull();
  });

  it("From Template says the same against the zone being named", async () => {
    open(
      <ZoneTemplateModal
        groupId="g1"
        onClose={() => {}}
        onCreated={() => {}}
      />,
    );
    fireEvent.click(await screen.findByText("Active Directory zone"));
    fireEvent.change(screen.getByLabelText("Zone name"), {
      target: { value: "corp.example.com" },
    });
    fireEvent.change(field(), { target: { value: "dc01.corp.example.com" } });

    expect(
      screen.getByText("dc01.corp.example.com.corp.example.com."),
    ).toBeTruthy();
    expect(screen.getByText(/relative to the zone/)).toBeTruthy();
  });

  it("says nothing about a field that is no host name", async () => {
    apply();
    fireEvent.click(await screen.findByText("TLS-RPT reporting"));
    fireEvent.change(screen.getByLabelText(/Report address/), {
      target: { value: "mailto:a@example.com" },
    });
    expect(screen.queryByText(/Points to/)).toBeNull();
  });

  it("drops a refused preview's error when another template is picked", async () => {
    apply();
    fireEvent.click(await screen.findByText("Active Directory zone"));
    fireEvent.click(screen.getByRole("button", { name: "Preview" }));
    await screen.findByText(/hostname is required/);

    fireEvent.click(screen.getByText("TLS-RPT reporting"));

    await waitFor(() =>
      expect(screen.queryByText(/hostname is required/)).toBeNull(),
    );
  });
});
