/**
 * @vitest-environment jsdom
 *
 * Moving a peer that has a stored TCP-MD5 password asks for it before Save.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

import type { BGPLGCollector, BGPLGPeer } from "@/lib/api";

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    asnsApi: { ...actual.asnsApi, list: async () => ({ items: [] }) },
    networkApi: {
      ...actual.networkApi,
      listDevices: async () => ({ items: [] }),
    },
  };
});

import { PeerFormModal } from "./SessionsTab";

afterEach(cleanup);

const PEER = {
  id: "p1",
  name: "edge1",
  collector_id: "c1",
  local_asn: 65000,
  peer_asn: 65001,
  peer_address: "192.0.2.1",
  address_families: ["ipv4-unicast"],
  md5_password_set: true,
  max_prefixes: 10000,
  import_filter: { mode: "accept_all" },
  matched_asn_id: null,
  peer_router_id: null,
  enabled: true,
  description: "",
} as unknown as BGPLGPeer;

function open() {
  render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter>
        <PeerFormModal
          existing={PEER}
          collectors={[{ id: "c1", name: "lg" } as BGPLGCollector]}
          onClose={() => {}}
        />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const save = () =>
  screen.getByRole<HTMLButtonElement>("button", { name: "Save changes" });
const address = () => screen.getByDisplayValue(/^192\.0\.2\./);
const move = (value: string) =>
  fireEvent.change(address(), { target: { value } });
const password = () =>
  screen.getByPlaceholderText<HTMLInputElement>(/unchanged|re-enter/);

describe("peer with a stored password", () => {
  it("asks for it when the neighbor address changes", () => {
    open();
    expect(save().disabled).toBe(false);
    move("192.0.2.9");
    expect(save().disabled).toBe(true);
    expect(password().required).toBe(true);
    fireEvent.change(password(), { target: { value: "typed" } });
    expect(save().disabled).toBe(false);
    move("192.0.2.1");
    expect(password().value).toBe("");
    expect(save().disabled).toBe(false);
  });

  it("is satisfied by clearing the password", () => {
    open();
    move("192.0.2.9");
    fireEvent.click(screen.getByLabelText("Clear stored password"));
    expect(save().disabled).toBe(false);
  });
});
