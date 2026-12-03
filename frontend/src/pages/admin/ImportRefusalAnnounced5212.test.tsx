/**
 * @vitest-environment jsdom
 *
 * #5212: the BIND and Kea import tabs drew a refused preview in a red box
 * with no role, so a screen reader said nothing. The box is an alert.
 *
 * (Harness copied from ImportUpload3038.test.tsx.)
 *
 * The BIND9 / Kea import tabs upload a file (#3038).
 *
 * The API client defaults to `Content-Type: application/json`, and axios
 * turns a FormData into JSON under that header (a File becomes `{}`), so
 * the preview reached a route that reads form fields and answered 422. The
 * page then rendered the 422's `detail` — an array of objects — as a React
 * child and the error boundary replaced it. These drive the real pages
 * through the real client with only the transport stubbed, so they see the
 * request as the server would.
 */
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { AxiosError, type InternalAxiosRequestConfig } from "axios";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { api } from "@/lib/api";
import { DNSImportPage } from "./DNSImportPage";
import { DHCPImportPage } from "./DHCPImportPage";

const GROUP_ID = "11111111-1111-4111-8111-111111111111";

let sent: InternalAxiosRequestConfig[] = [];
let previewStatus = 400;
let previewDetail: unknown;
const originalAdapter = api.defaults.adapter;

function respond(
  config: InternalAxiosRequestConfig,
  status: number,
  data: unknown,
) {
  const response = { data, status, statusText: "", headers: {}, config };
  if (status >= 400) {
    return Promise.reject(
      new AxiosError("failed", "ERR_BAD_REQUEST", config, null, response),
    );
  }
  return Promise.resolve(response);
}

beforeEach(() => {
  sent = [];
  previewStatus = 400;
  previewDetail = "Archive is neither ZIP nor tar";
  api.defaults.adapter = (config) => {
    const url = config.url ?? "";
    sent.push(config);
    if (url.endsWith("/auth/me/permissions"))
      return respond(config, 200, { is_superadmin: true, grants: [] });
    if (url === "/dns/groups")
      return respond(config, 200, [{ id: GROUP_ID, name: "default" }]);
    if (url === "/dhcp/server-groups")
      return respond(config, 200, [{ id: GROUP_ID, name: "default" }]);
    if (url.endsWith("/preview"))
      return respond(config, previewStatus, { detail: previewDetail });
    return respond(config, 200, []);
  };
});

afterEach(() => {
  cleanup();
  api.defaults.adapter = originalAdapter;
});

async function show(page: React.ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const view = render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{page}</MemoryRouter>
    </QueryClientProvider>,
  );
  await act(async () => {});
  return view;
}

async function fillAndPreview(container: HTMLElement, fileName: string) {
  const file = new File(["{}"], fileName, { type: "application/octet-stream" });
  const input = container.querySelector(
    'input[type="file"]',
  ) as HTMLInputElement;
  fireEvent.change(input, { target: { files: [file] } });
  await waitFor(() =>
    expect(
      screen.getAllByRole("combobox")[0].querySelectorAll("option").length,
    ).toBeGreaterThan(1),
  );
  fireEvent.change(screen.getAllByRole("combobox")[0], {
    target: { value: GROUP_ID },
  });
  const button = screen.getByRole("button", { name: /Preview import/ });
  await waitFor(() =>
    expect((button as HTMLButtonElement).disabled).toBe(false),
  );
  fireEvent.click(button);
  await waitFor(() =>
    expect(sent.some((c) => c.url?.endsWith("/preview"))).toBe(true),
  );
  await act(async () => {});
  return file;
}

describe("import refusals are announced (#5212)", () => {
  it("the BIND9 tab's refused preview is an alert", async () => {
    const { container } = await show(<DNSImportPage />);
    await fillAndPreview(container, "named.zip");
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Archive is neither ZIP nor tar");
  });

  it("the Kea tab's refused preview is an alert", async () => {
    const { container } = await show(<DHCPImportPage />);
    await fillAndPreview(container, "kea-dhcp4.conf");
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Archive is neither ZIP nor tar");
  });
});
