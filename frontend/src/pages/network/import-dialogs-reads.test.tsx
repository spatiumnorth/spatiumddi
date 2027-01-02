/**
 * @vitest-environment jsdom
 *
 * Two import dialogs do not act on a read they do not have: DICOM Preview is
 * off while the import runs (#6976), and Import Network Devices previews only
 * once it has the IP spaces, naming a failed read (#6984).
 */
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, describe, expect, it, vi } from "vitest";

const listSpaces = vi.fn();
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    ipamApi: { ...actual.ipamApi, listSpaces: () => listSpaces() },
    dicomApi: {
      ...actual.dicomApi,
      importPreview: () =>
        Promise.resolve({
          create_count: 1,
          update_count: 0,
          skip_count: 0,
          error_count: 0,
          rows: [],
        }),
      importCommit: () => new Promise(() => {}),
    },
  };
});

const { ImportModal } = await import("./DICOMPage");
const { NetworkImportModal } = await import("./NetworkImportExportModal");

afterEach(cleanup);

function show(ui: React.ReactNode) {
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      {ui}
    </QueryClientProvider>,
  );
}

const button = (name: RegExp) =>
  screen.getByRole<HTMLButtonElement>("button", { name });
const paste = (text: string) =>
  fireEvent.change(document.querySelector("textarea")!, {
    target: { value: text },
  });

describe("DICOM import (#6976)", () => {
  it("turns Preview off while the import runs", async () => {
    show(<ImportModal onClose={() => {}} />);
    paste("AE Title\nSCANNER1");
    fireEvent.click(button(/^Preview$/));
    await waitFor(() => expect(button(/^Import$/).disabled).toBe(false));
    fireEvent.click(button(/^Import$/));
    await waitFor(() => expect(button(/Importing/)).toBeTruthy());
    expect(button(/^Preview$/).disabled).toBe(true);
  });
});

describe("Import Network Devices (#6984)", () => {
  it("holds Preview until the IP spaces are read", async () => {
    let answer!: (spaces: unknown[]) => void;
    listSpaces.mockReturnValue(new Promise((r) => (answer = r)));
    show(<NetworkImportModal onClose={() => {}} />);
    paste("name,ip_address,ip_space_name\nsw1,10.0.0.1,Default");
    expect(button(/^Preview$/).disabled).toBe(true);
    answer([{ id: "s1", name: "Default" }]);
    await waitFor(() => expect(button(/^Preview$/).disabled).toBe(false));
  });

  it("names a read that failed", async () => {
    listSpaces.mockRejectedValue({ response: { status: 403, data: {} } });
    show(<NetworkImportModal onClose={() => {}} />);
    await screen.findByText(/permission to see IP spaces/);
    expect(button(/^Preview$/).disabled).toBe(true);
  });
});
