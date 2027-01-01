/**
 * @vitest-environment jsdom
 *
 * An archive leaves out the logs, metric samples and scan history (#6582).
 * The picker says what that means for a restore: a full one empties them, a
 * selective one cannot tick them.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { BackupSection } from "@/lib/api";

const sec = (over: Partial<BackupSection>): BackupSection => ({
  key: "x",
  label: "X",
  description: "",
  table_count: 1,
  volatile: false,
  selectable: true,
  also_restores: [],
  ...over,
});
const catalog: BackupSection[] = [
  sec({
    key: "ipam",
    label: "IPAM",
    also_restores: [
      { key: "nmap_history", label: "Nmap scan history", tables: ["scans"] },
      { key: "dns", label: "DNS", tables: ["dns_zone"] },
    ],
  }),
  sec({ key: "dns", label: "DNS" }),
  sec({ key: "logs", label: "Logs", volatile: true }),
  sec({ key: "nmap_history", label: "Nmap scan history", volatile: true }),
];
const listSections = vi.fn(() => Promise.resolve(catalog));
vi.mock("@/lib/api", async (importOriginal) => {
  const actual = await importOriginal<typeof import("@/lib/api")>();
  return { ...actual, backupApi: { listSections } };
});
const { BackupSectionsPicker } = await import("./BackupSectionsPicker");

afterEach(cleanup);

function mount(over: {
  mode: "full" | "selective";
  selected?: string[];
  leftOut?: string[];
}) {
  const onChange = vi.fn();
  render(
    <QueryClientProvider client={new QueryClient()}>
      <BackupSectionsPicker
        mode={over.mode}
        onModeChange={() => {}}
        selected={over.selected ?? []}
        onChange={onChange}
        leftOut={over.leftOut}
      />
    </QueryClientProvider>,
  );
  return onChange;
}
async function row(label: string) {
  const li = (
    await screen.findByText(label, { selector: "li strong" })
  ).closest("li")!;
  return {
    box: within(li).getByRole("checkbox") as HTMLInputElement,
    text: li.textContent ?? "",
  };
}

describe("a full restore of an archive with sections left out", () => {
  it("names the sections that end up empty", async () => {
    mount({ mode: "full", leftOut: ["logs", "nmap_history"] });
    const note = await screen.findByText(/Logs, Nmap scan history/);
    expect(note.textContent).toMatch(/not in this archive/i);
    expect(note.textContent).toMatch(/empty/);
  });

  it("says nothing of an archive that holds everything", async () => {
    mount({ mode: "full", leftOut: [] });
    mount({ mode: "full" });
    await vi.waitFor(() => expect(listSections).toHaveBeenCalled());
    expect(screen.queryByText(/not in this archive/i)).toBeNull();
  });
});

describe("a selective restore of an archive with sections left out", () => {
  it("does not let them be ticked, and says why", async () => {
    mount({
      mode: "selective",
      selected: ["dns"],
      leftOut: ["logs"],
    });
    const logs = await row("Logs");
    expect(logs.box.disabled).toBe(true);
    expect(logs.box.checked).toBe(false);
    expect(logs.text).toMatch(/not in this archive/);
    const nmap = await row("Nmap scan history");
    expect(nmap.box.disabled).toBe(false);
    expect(nmap.text).not.toMatch(/not in this archive/);
  });

  it("does not tick them by itself", async () => {
    const onChange = mount({ mode: "selective", leftOut: ["dns"] });
    await vi.waitFor(() => expect(onChange).toHaveBeenCalledWith(["ipam"]));
  });

  it("drops one that was ticked for an archive picked earlier", async () => {
    const onChange = mount({
      mode: "selective",
      selected: ["ipam", "logs"],
      leftOut: ["logs", "nmap_history"],
    });
    await vi.waitFor(() => expect(onChange).toHaveBeenCalledWith(["ipam"]));
  });

  it("keeps a selection the archive can serve as it is", async () => {
    const onChange = mount({
      mode: "selective",
      selected: ["ipam", "logs"],
      leftOut: ["nmap_history"],
    });
    await row("Logs");
    expect(onChange).not.toHaveBeenCalled();
  });

  it("says which tables it reaches end up empty", async () => {
    mount({
      mode: "selective",
      selected: ["ipam"],
      leftOut: ["nmap_history"],
    });
    const reach = await screen.findByTestId("selective-reach");
    const [nmap, dns] = ["Nmap scan history", "DNS"].map(
      (l) => within(reach).getByText(l).closest("li")!.textContent,
    );
    expect(nmap).toMatch(/scans.*not in this archive.*empty/i);
    expect(dns).not.toMatch(/not in this archive/i);
  });
});
