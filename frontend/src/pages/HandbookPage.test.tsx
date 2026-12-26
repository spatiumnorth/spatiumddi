/**
 * @vitest-environment jsdom
 *
 * The Network handbook's Generate tab (#6031): chapters show why they are or
 * are not available, what is unticked is not asked for, and the export is
 * requested with the chosen options.
 */
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { HandbookChapter, HandbookOutline } from "@/lib/api";

const outline = vi.fn();
const download = vi.fn();

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
    },
    featureModulesApi: {
      ...actual.featureModulesApi,
      list: () => Promise.resolve([]),
    },
    sitesApi: {
      ...actual.sitesApi,
      list: () => Promise.resolve({ items: [], total: 0 }),
    },
    customersApi: {
      ...actual.customersApi,
      list: () => Promise.resolve({ items: [], total: 0 }),
    },
    handbookApi: { outline, download },
  };
});

const { HandbookPage } = await import("@/pages/HandbookPage");
const { totalsSentence } = await import("@/lib/handbook");

function chapter(
  key: string,
  title: string,
  extra: Partial<HandbookChapter> = {},
): HandbookChapter {
  return {
    key,
    title,
    state: "included",
    reason: "",
    count_label: "ready",
    omitted: [],
    pages: 1,
    ...extra,
  };
}

const answer: HandbookOutline = {
  title: "Network handbook",
  scope_label: "Whole install",
  chapters: [
    chapter("overview", "Overview"),
    chapter("sites", "Sites", { count_label: "3 sites", pages: 4 }),
    chapter("services", "Services", {
      state: "module_off",
      reason: "Services is off",
      pages: 0,
    }),
  ],
  totals: {
    sites: 3,
    subnets: 16,
    addresses: 900,
    zones: null,
    scopes: 1,
    servers: 2,
    devices: null,
  },
  estimated_pages: 6,
  redacted: 0,
};

beforeEach(() => {
  outline.mockReset().mockResolvedValue(answer);
  download.mockReset().mockResolvedValue(undefined);
});
afterEach(() => {
  cleanup();
  window.localStorage.clear();
});

function show() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <HandbookPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("Network handbook page", () => {
  it("names what is left out and will not tick it", async () => {
    show();
    await screen.findByText("3 sites");
    const off = screen.getByRole("checkbox", { name: /Services/ });
    expect((off as HTMLInputElement).disabled).toBe(true);
    expect((off as HTMLInputElement).checked).toBe(false);
    expect(document.body.textContent).toContain("feature off");
    expect(document.body.textContent).toContain(
      "Services, because that feature is off.",
    );
    expect(document.body.textContent).toContain("About 6 pages");
  });

  it("asks only for the ticked chapters, and counts only their pages", async () => {
    show();
    await screen.findByText("3 sites");
    const user = userEvent.setup();
    await user.click(screen.getByRole("checkbox", { name: /Sites/ }));
    expect(document.body.textContent).toContain("About 2 pages");
    await user.selectOptions(screen.getByLabelText("File"), "md");
    await user.click(screen.getByRole("button", { name: /Generate handbook/ }));
    await waitFor(() => expect(download).toHaveBeenCalled());
    expect(download.mock.calls[0][0]).toBe("md");
    expect(download.mock.calls[0][1].chapters).toEqual(["overview"]);
  });

  it("remembers the paper size", async () => {
    show();
    const size = await screen.findByLabelText("Page size");
    expect((size as HTMLSelectElement).value).toBe("letter");
    await userEvent.setup().selectOptions(size, "a4");
    cleanup();

    show();
    await screen.findByText("3 sites");
    const again = screen.getByLabelText("Page size") as HTMLSelectElement;
    expect(again.value).toBe("a4");
    await userEvent
      .setup()
      .click(screen.getByRole("button", { name: /Generate handbook/ }));
    await waitFor(() => expect(download).toHaveBeenCalled());
    expect(download.mock.calls[0][1].page_size).toBe("a4");
  });

  it("cannot generate with nothing ticked", async () => {
    show();
    await screen.findByText("3 sites");
    await userEvent
      .setup()
      .click(screen.getByRole("button", { name: "Select none" }));
    const button = screen.getByRole("button", { name: /Generate handbook/ });
    expect((button as HTMLButtonElement).disabled).toBe(true);
  });

  it("leaves unreadable totals out of the sentence", () => {
    expect(totalsSentence(answer.totals)).toBe(
      "3 sites, 16 subnets and 1 DHCP scope.",
    );
  });
});
