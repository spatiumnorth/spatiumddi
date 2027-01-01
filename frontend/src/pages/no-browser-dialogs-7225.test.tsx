/**
 * @vitest-environment jsdom
 *
 * #7225: the console asks, renames and reports with its own dialogs. Each
 * dialog names its item, Cancel sends nothing, a double press sends once, a
 * refusal stays in the open dialog, and focus lands somewhere sensible.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { ReactNode } from "react";

const m = vi.hoisted(() => ({
  communities: [] as Record<string, unknown>[],
  peerings: [] as Record<string, unknown>[],
  deleteCommunity: vi.fn(),
  deletePeering: vi.fn(),
  deleteRule: vi.fn(),
  deletePolicy: vi.fn(),
  clonePolicy: vi.fn(),
  deleteError: vi.fn(),
  deleteDomain: vi.fn(),
  deleteArchive: vi.fn(),
  renameChat: vi.fn(),
  deleteChat: vi.fn(),
}));

const community = (id: string, value: string) => ({
  id,
  value,
  kind: "regular",
  name: "",
});
const chat = {
  id: "c1",
  name: "Old name",
  model: "m",
  provider_id: null,
  message_count: 1,
};

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      me: async () => ({ id: "u1", is_superadmin: true }),
      myPermissions: async () => ({ is_superadmin: true, grants: [] }),
    },
    asnsApi: {
      ...actual.asnsApi,
      listCommunities: async () => [...m.communities],
      listStandardCommunities: async () => [],
      deleteCommunity: m.deleteCommunity,
      listPeerings: async () => [...m.peerings],
      deletePeering: m.deletePeering,
    },
    alertsApi: {
      ...actual.alertsApi,
      listRules: async () => [
        {
          id: "r1",
          name: "Disk rule",
          rule_type: "subnet_utilization",
          severity: "warning",
          enabled: true,
          channels: [],
        },
      ],
      listEventsPage: async () => ({ items: [], total: 0 }),
      deleteRule: m.deleteRule,
    },
    conformityApi: {
      ...actual.conformityApi,
      listPolicies: async () => [
        {
          id: "p1",
          name: "My policy",
          framework: "pci",
          target_kind: "subnet",
          check_kind: "x",
          severity: "warning",
          enabled: false,
          is_builtin: false,
        },
      ],
      summary: async () => ({ frameworks: [] }),
      listCheckKinds: async () => [],
      listResults: async () => [],
      deletePolicy: m.deletePolicy,
      clonePolicy: m.clonePolicy,
    },
    diagnosticsApi: {
      ...actual.diagnosticsApi,
      list: async () => [
        {
          id: "e1",
          service: "api",
          exception_class: "KeyError",
          message: "boom",
          occurrence_count: 1,
          last_seen_at: "2026-01-01T00:00:00Z",
          acknowledged_by: null,
          suppressed_until: null,
        },
      ],
      stats: async () => ({ total: 1, unacknowledged: 1, noisy_unacked: 0 }),
      get: async () => ({
        exception_class: "KeyError",
        message: "boom",
        traceback: "Traceback",
        context_json: {},
        fingerprint: "abcdef0123456789",
        service: "api",
        occurrence_count: 1,
      }),
      delete: m.deleteError,
    },
    aiApi: {
      ...actual.aiApi,
      listSessions: async () => [{ ...chat }],
      updateSession: m.renameChat,
      deleteSession: m.deleteChat,
      myUsage: async () => null,
      listPrompts: async () => [],
    },
  };
});

const { CommunitiesTab } = await import("./network/CommunitiesTab");
const { PeeringsTab } = await import("./network/PeeringsTab");
const { AlertsPage } = await import("./admin/AlertsPage");
const { ConformityPage } = await import("./admin/ConformityPage");
const { DiagnosticsErrorsPage } = await import("./admin/DiagnosticsErrorsPage");
const { CopilotDrawer } = await import("@/components/copilot/CopilotDrawer");

Element.prototype.scrollTo ??= () => {};

const refusal = {
  isAxiosError: true,
  response: { status: 409, data: { detail: "it is still in use" } },
};

function show(node: ReactNode) {
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter>
        <main>{node}</main>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const button = (name: string) => screen.getByRole("button", { name });
// The topmost one: the Copilot drawer is itself a dialog.
const inDialog = (name: string) =>
  within(screen.getAllByRole("dialog").at(-1)!).getByRole("button", { name });

beforeEach(() => {
  m.communities = [community("a", "65000:1"), community("b", "65000:2")];
  m.peerings = [
    {
      id: "x",
      local_asn_id: "as1",
      peer_asn_id: "as2",
      peer_asn_number: 65001,
      local_asn_number: 65000,
      relationship_type: "peer",
      description: "",
    },
  ];
});
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  Object.values(m).forEach((v) => {
    if (typeof v === "function") v.mockReset();
  });
});

describe("Delete community", () => {
  const open = async () => {
    show(<CommunitiesTab asnId="as1" />);
    const [first] = await screen.findAllByRole("button", { name: "Delete" });
    await userEvent.click(first);
    return first;
  };

  it("names the community, and Cancel sends nothing and hands focus back", async () => {
    const opener = await open();
    expect(screen.getByRole("dialog").textContent).toContain(
      'Delete community "65000:1"? This cannot be undone.',
    );
    expect(document.activeElement).toBe(button("Cancel"));
    await userEvent.keyboard("{Enter}");
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(m.deleteCommunity).not.toHaveBeenCalled();
    expect(document.activeElement).toBe(opener);
  });

  it("sends once on a double press, and a refusal stays in the dialog", async () => {
    let refuse: (e: unknown) => void = () => {};
    m.deleteCommunity.mockReturnValue(
      new Promise((_, reject) => {
        refuse = reject;
      }),
    );
    await open();
    const yes = inDialog("Delete community");
    // Both presses before React can re-render the button as disabled.
    act(() => {
      yes.click();
      yes.click();
    });
    await waitFor(() => expect(yes.textContent).toBe("Working…"));
    fireEvent.keyDown(window, { key: "Escape" });
    expect(screen.getByRole("dialog")).toBeTruthy();
    await act(async () => refuse(refusal));
    expect((await screen.findByRole("alert")).textContent).toBe(
      "it is still in use",
    );
    expect(screen.getByRole("dialog")).toBeTruthy();
    expect(m.deleteCommunity).toHaveBeenCalledTimes(1);
  });

  it("closes on success and lands on the next row's Delete", async () => {
    m.deleteCommunity.mockImplementation(async () => {
      m.communities = m.communities.slice(1);
    });
    await open();
    await userEvent.click(inDialog("Delete community"));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    await waitFor(() => expect(document.activeElement).toBe(button("Delete")));
    expect(m.deleteCommunity).toHaveBeenCalledWith("a");
  });
});

describe("the other delete dialogs", () => {
  it.each([
    [
      "peering",
      () => <PeeringsTab asnId="as1" />,
      "Delete",
      "Delete peering with AS65001 (peer)? This cannot be undone.",
      "Delete peering",
      () => m.deletePeering,
    ],
    [
      "alert rule",
      () => <AlertsPage />,
      "Delete",
      'Delete rule "Disk rule"?',
      "Delete rule",
      () => m.deleteRule,
    ],
    [
      "conformity policy",
      () => <ConformityPage />,
      "Delete",
      'Delete policy "My policy"? This removes the policy and every evaluation result it produced.',
      "Delete policy",
      () => m.deletePolicy,
    ],
    [
      "error row",
      () => <DiagnosticsErrorsPage />,
      "Delete",
      "Suppress is the gentler option for noisy crashes.",
      "Delete error row",
      () => m.deleteError,
    ],
  ])(
    "%s: asks, sends once, and keeps a refusal on screen",
    async (_what, page, opener, message, confirmLabel, api) => {
      api().mockRejectedValue(refusal);
      show(page());
      await userEvent.click(
        await screen.findByRole("button", { name: opener }),
      );
      expect(screen.getByRole("dialog").textContent).toContain(message);
      expect(api()).not.toHaveBeenCalled();
      await userEvent.click(inDialog(confirmLabel));
      expect((await screen.findByRole("alert")).textContent).toContain(
        "it is still in use",
      );
      expect(screen.getByRole("dialog")).toBeTruthy();
      expect(api()).toHaveBeenCalledTimes(1);
      await userEvent.click(inDialog("Cancel"));
      expect(screen.queryByRole("dialog")).toBeNull();
    },
  );

  it("shows a failed policy clone on the page", async () => {
    m.clonePolicy.mockRejectedValue(refusal);
    show(<ConformityPage />);
    await userEvent.click(await screen.findByRole("button", { name: "Clone" }));
    expect((await screen.findByRole("alert")).textContent).toContain(
      "it is still in use",
    );
  });
});

describe("Submit bug", () => {
  it("opens GitHub only from the dialog's button, within its click", async () => {
    const opened = vi.spyOn(window, "open").mockReturnValue(null);
    show(<DiagnosticsErrorsPage />);
    await userEvent.click(
      await screen.findByRole("button", { name: "Expand" }),
    );
    await userEvent.click(
      await screen.findByRole("button", { name: /Submit bug/ }),
    );
    expect(screen.getByRole("dialog").textContent).toContain(
      "please review before posting",
    );
    expect(opened).not.toHaveBeenCalled();
    fireEvent.click(inDialog("Open GitHub"));
    // No await between the click and the tab, or a popup blocker stops it.
    expect(opened).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole("dialog")).toBeNull();
  });
});

describe("Copilot chat history", () => {
  async function openHistory() {
    const onClose = vi.fn();
    show(
      <CopilotDrawer
        onClose={onClose}
        pendingContext={null}
        onContextConsumed={() => {}}
      />,
    );
    await userEvent.click(screen.getByTitle("Recent chats"));
    await screen.findByTitle("Rename");
    return onClose;
  }

  it("renames in a dialog, keeping it open on a refusal", async () => {
    m.renameChat.mockRejectedValueOnce(refusal).mockResolvedValue(chat);
    const onClose = await openHistory();
    await userEvent.click(screen.getByTitle("Rename"));
    const field = screen.getByRole("textbox", { name: /Old name/ });
    expect(document.activeElement).toBe(field);
    await userEvent.clear(field);
    await userEvent.type(field, "  New name {Enter}");
    expect((await screen.findByRole("alert")).textContent).toContain(
      "it is still in use",
    );
    await userEvent.click(inDialog("Rename chat"));
    await waitFor(() =>
      expect(screen.queryByRole("textbox", { name: /Old name/ })).toBeNull(),
    );
    expect(m.renameChat).toHaveBeenLastCalledWith("c1", { name: "New name" });
    expect(m.renameChat).toHaveBeenCalledTimes(2);
    expect(onClose).not.toHaveBeenCalled();
  });

  it("Escape closes only the dialog over the drawer", async () => {
    const onClose = await openHistory();
    await userEvent.click(screen.getByTitle("Delete"));
    expect(screen.getByText('Delete chat "Old name"?')).toBeTruthy();
    await userEvent.keyboard("{Escape}");
    expect(screen.queryByText('Delete chat "Old name"?')).toBeNull();
    expect(onClose).not.toHaveBeenCalled();
    expect(m.deleteChat).not.toHaveBeenCalled();
  });

  it("keeps a refused delete in the dialog, with focus still in it", async () => {
    m.deleteChat.mockRejectedValue(refusal);
    await openHistory();
    await userEvent.click(screen.getByTitle("Delete"));
    await userEvent.click(inDialog("Delete chat"));
    const alert = await screen.findByRole("alert");
    const dialog = alert.closest('[role="dialog"]')!;
    expect(dialog.contains(document.activeElement)).toBe(true);
    expect(m.deleteChat).toHaveBeenCalledTimes(1);
  });
});
