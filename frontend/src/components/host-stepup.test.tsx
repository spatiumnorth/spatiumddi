/**
 * @vitest-environment jsdom
 *
 * The SSH and package source sections save without a password, show the
 * confirmation only when the server asks, and send it on the next save. The
 * approval dialog sends it with the approval.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import type { ReactElement } from "react";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

import type { PlatformSettings } from "@/lib/api";

const update = vi.fn();
const updateApt = vi.fn();

vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return {
    ...actual,
    settingsApi: { ...actual.settingsApi, update, updateApt },
    applianceApi: {
      ...actual.applianceApi,
      getRemoteAccess: () => Promise.reject(new Error("none")),
    },
  };
});

const { SSHSection } = await import("./SSHSection");
const { AptSection } = await import("./AptSection");
const { ApprovalModal } = await import("@/pages/appliance/ApprovalModal");

const values = {
  ssh_authorized_keys: [],
  ssh_password_auth_enabled: true,
  ssh_allow_root_login: false,
  ssh_port: 22,
  ssh_allowed_source_networks: [],
  ssh_lockdown: false,
  apt_managed: false,
  apt_sources: [],
  apt_gpg_keys: [],
  apt_proxy_http: "",
  apt_proxy_https: "",
  apt_proxy_no_proxy: "",
  apt_auth: [],
  apt_unattended_upgrades_enabled: true,
  apt_unattended_origins: [],
  apt_unattended_blocklist: [],
  apt_unattended_automatic_reboot: false,
  apt_unattended_reboot_time: "02:00",
} as unknown as PlatformSettings;

const asked = {
  response: {
    status: 403,
    headers: { "x-stepup-required": "true" },
    data: { detail: "This needs re-confirmation." },
  },
};
const wrong = {
  response: {
    status: 403,
    headers: {},
    data: { detail: "Password or authenticator code is incorrect" },
  },
};

function mount(ui: ReactElement) {
  return render(
    <QueryClientProvider
      client={
        new QueryClient({
          defaultOptions: {
            queries: { retry: false },
            mutations: { retry: false },
          },
        })
      }
    >
      {ui}
    </QueryClientProvider>,
  );
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

const password = () => screen.queryByLabelText(/^Password \(local/);

describe("host settings confirmation", () => {
  for (const c of [
    {
      name: "SSH",
      save: "Save SSH settings",
      mock: update,
      el: <SSHSection values={values} isSuperadmin applianceMode inputCls="" />,
      edit: () =>
        fireEvent.change(screen.getByRole("spinbutton"), {
          target: { value: "2222" },
        }),
    },
    {
      name: "package sources",
      save: "Save",
      mock: updateApt,
      el: <AptSection values={values} isSuperadmin applianceMode inputCls="" />,
      edit: () => fireEvent.click(screen.getAllByRole("switch")[0]),
    },
  ]) {
    it(`${c.name}: asks only when the server does`, async () => {
      c.mock
        .mockRejectedValueOnce(asked)
        .mockRejectedValueOnce(wrong)
        .mockResolvedValue(values);
      mount(c.el);
      c.edit();
      expect(password()).toBeNull();
      const save = () =>
        fireEvent.click(screen.getByRole("button", { name: c.save }));

      save();
      await waitFor(() => expect(password()).not.toBeNull());
      expect(c.mock.mock.calls[0][0]).not.toHaveProperty("stepup_password");

      fireEvent.change(password()!, { target: { value: "typo" } });
      save();
      await screen.findByText(/authenticator code is incorrect/);
      expect(c.mock.mock.calls[1][0]).toMatchObject({
        stepup_password: "typo",
      });

      fireEvent.change(password()!, { target: { value: "right" } });
      save();
      await waitFor(() => expect(password()).toBeNull());
      expect(c.mock.mock.calls[2][0]).toMatchObject({
        stepup_password: "right",
      });
    });
  }
});

describe("package sources after a confirmed save", () => {
  it("shows the proxy as the server reads it, not the credential typed", async () => {
    updateApt.mockResolvedValue({
      ...values,
      apt_proxy_http: "http://***@proxy.example.test:3128",
    });
    mount(
      <AptSection values={values} isSuperadmin applianceMode inputCls="" />,
    );
    const proxy = screen.getByPlaceholderText(
      /^HTTP proxy/,
    ) as HTMLInputElement;
    fireEvent.change(proxy, {
      target: { value: "http://apt:typed@proxy.example.test:3128" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(proxy.value).toBe("http://***@proxy.example.test:3128"),
    );
  });
});

describe("ApprovalModal", () => {
  it("sends the password with the approval and shows the refusal", () => {
    const onConfirm = vi.fn();
    mount(
      <ApprovalModal
        hostname="node-b"
        reauthorize={false}
        pending={false}
        error={wrong}
        onConfirm={onConfirm}
        onClose={() => {}}
      />,
    );
    expect(screen.getByRole("alert").textContent).toContain("incorrect");
    const approve = screen.getByRole("button", { name: "Approve" });
    expect((approve as HTMLButtonElement).disabled).toBe(true);
    fireEvent.change(password()!, { target: { value: "right" } });
    fireEvent.click(approve);
    expect(onConfirm).toHaveBeenCalledWith({
      stepup_password: "right",
      stepup_totp_code: null,
    });
  });
});
