/**
 * @vitest-environment jsdom
 *
 * #6207: below `md` the IPAM, DNS, DHCP and VLANs trees fold away behind a
 * button above the detail pane; from `md` up they stay the panes beside it.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, useLocation } from "react-router-dom";
import { createPortal } from "react-dom";
import { ResizablePane, useFoldingPane } from "@/components/ui/resizable-pane";

type Answer = (...args: unknown[]) => unknown;
const answers: Record<string, Record<string, Answer>> = {};

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const pending = () => new Promise(() => {});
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
                : (...args: unknown[]) =>
                    (answers[name]?.[method] ?? pending)(...args),
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { IPAMPage } = await import("./ipam/IPAMPage");
const { DNSPage } = await import("./dns/DNSPage");
const { DHCPPage } = await import("./dhcp/DHCPPage");
const { VLANsPage } = await import("./vlans/VLANsPage");

let wide = false;
const listeners = new Set<() => void>();

function stubViewport(isWide: boolean) {
  wide = isWide;
  vi.stubGlobal("matchMedia", (query: string) => ({
    get matches() {
      if (query === "(min-width: 768px)") return wide;
      if (query === "not all and (min-width: 768px)") return !wide;
      return false;
    },
    media: query,
    addEventListener: (_: string, fn: () => void) => listeners.add(fn),
    removeEventListener: (_: string, fn: () => void) => listeners.delete(fn),
  }));
}

/** Turn the device: every media-query listener fires. */
function rotate(isWide: boolean) {
  wide = isWide;
  act(() => listeners.forEach((fn) => fn()));
}

afterEach(() => {
  cleanup();
  listeners.clear();
  vi.unstubAllGlobals();
  for (const name of Object.keys(answers)) delete answers[name];
  sessionStorage.clear();
});

function Probe() {
  const l = useLocation();
  return <div data-testid="loc">{l.search}</div>;
}

function mount(page: React.ReactNode, url = "/") {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[url]}>
        {page}
        <Probe />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const rows = [
  { id: "e1", name: "Alpha" },
  { id: "e2", name: "Beta" },
];
const list = () => Promise.resolve(rows);

const PAGES = [
  {
    title: "IPAM",
    Page: IPAMPage,
    api: { ipamApi: { listSpaces: list } },
    name: "IP space",
    handle: "Resize IP spaces tree",
  },
  {
    title: "DNS",
    Page: DNSPage,
    api: { dnsApi: { listGroups: list } },
    name: "Server group",
    handle: "Resize DNS server groups tree",
  },
  {
    title: "DHCP",
    Page: DHCPPage,
    api: { dhcpApi: { listGroups: list } },
    name: "Server group",
    handle: "Resize DHCP server groups tree",
  },
  {
    title: "VLANs",
    Page: VLANsPage,
    api: { vlansApi: { listRouters: list } },
    name: "Router",
    handle: "Resize routers tree",
  },
];

/** The pane itself: what the handle or the fold button controls. */
function tree(): HTMLElement {
  const handle = screen.queryByRole("separator");
  if (handle) return handle.previousElementSibling as HTMLElement;
  const fold = document.querySelector("button[aria-controls][aria-expanded]");
  return document.getElementById(fold!.getAttribute("aria-controls")!)!;
}
/** The tree's row for a name, or null while the tree is folded. */
const row = (name: string) =>
  within(tree()).queryByRole("button", { name: new RegExp(`^${name}`) });
const toggle = (name: string, current: string) =>
  screen.getByRole("button", { name: `${name}: ${current}` });

describe.each(PAGES)("$title tree at phone width (#6207)", (p) => {
  it("folds away, opens, and closes again on a pick", async () => {
    stubViewport(false);
    Object.assign(answers, p.api);
    mount(<p.Page />);
    const button = toggle(p.name, "none selected");
    expect(button.getAttribute("aria-expanded")).toBe("false");
    expect(screen.queryByRole("separator")).toBeNull();

    fireEvent.click(button);
    expect(button.getAttribute("aria-expanded")).toBe("true");
    const beta = await waitFor(() => {
      const found = row("Beta");
      expect(found).not.toBeNull();
      return found!;
    });
    fireEvent.click(beta);

    const after = toggle(p.name, "Beta");
    expect(after.getAttribute("aria-expanded")).toBe("false");
    expect(row("Beta")).toBeNull();
    // Focus lands on the detail pane, which is named after the item.
    expect(document.activeElement?.getAttribute("aria-label")).toBe("Beta");

    // Choosing the current item again closes it too.
    fireEvent.click(after);
    fireEvent.click(row("Beta")!);
    expect(after.getAttribute("aria-expanded")).toBe("false");
  });

  it("closes on Escape and returns focus to the button", async () => {
    stubViewport(false);
    Object.assign(answers, p.api);
    mount(<p.Page />);
    const button = toggle(p.name, "none selected");
    fireEvent.click(button);
    const alpha = await waitFor(() => {
      const found = row("Alpha");
      expect(found).not.toBeNull();
      return found!;
    });
    alpha.focus();
    fireEvent.keyDown(alpha, { key: "Escape" });
    expect(button.getAttribute("aria-expanded")).toBe("false");
    expect(document.activeElement).toBe(button);
  });

  it("is the pane beside the detail from md up, and keeps the selection across a rotation", async () => {
    stubViewport(true);
    Object.assign(answers, p.api);
    mount(<p.Page />);
    expect(screen.queryByRole("button", { name: /none selected/ })).toBeNull();
    expect(screen.getByRole("separator", { name: p.handle })).toBeTruthy();
    const beta = await waitFor(() => {
      const found = row("Beta");
      expect(found).not.toBeNull();
      return found!;
    });
    fireEvent.click(beta);

    rotate(false);
    expect(toggle(p.name, "Beta").getAttribute("aria-expanded")).toBe("false");
    rotate(true);
    // The same row element: the tree was hidden, not rebuilt.
    expect(row("Beta")).toBe(beta);
  });
});

describe("IPAM deep link at phone width (#6207)", () => {
  it("opens the linked space with the tree folded", async () => {
    stubViewport(false);
    answers.ipamApi = {
      listSpaces: list,
      listBlocks: () => Promise.resolve([]),
      listSubnets: () => Promise.resolve([]),
    };
    mount(<IPAMPage />, "/?space=e2");
    const button = await screen.findByRole("button", {
      name: "IP space: Beta",
    });
    expect(button.getAttribute("aria-expanded")).toBe("false");
    expect(screen.getByTestId("loc").textContent).toBe("?space=e2");
  });
});

function Portalled() {
  const fold = useFoldingPane("x");
  return (
    <ResizablePane
      fold={fold}
      foldName="Item"
      storageKey="t"
      defaultWidth={288}
      label="Resize"
    >
      {createPortal(<input aria-label="in a dialog" />, document.body)}
    </ResizablePane>
  );
}

describe("folded pane (#6207)", () => {
  it("leaves the Escape of a dialog opened from the pane alone", () => {
    stubViewport(false);
    render(<Portalled />);
    const button = screen.getByRole("button", { name: "Item: x" });
    fireEvent.click(button);
    fireEvent.keyDown(screen.getByLabelText("in a dialog"), { key: "Escape" });
    expect(button.getAttribute("aria-expanded")).toBe("true");
  });
});
