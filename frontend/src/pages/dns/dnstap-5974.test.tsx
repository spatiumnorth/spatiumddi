// @vitest-environment jsdom
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { DnstapCard } from "./DnstapOptions";
import { dnstapBody, dnstapForm } from "./dnstapForm";

describe("dnstap options (#5974)", () => {
  it("sends nothing for a group that never set it", () => {
    expect(dnstapBody(dnstapForm(null), null)).toBeNull();
  });

  it("round-trips a stored block unchanged, so Save sends no dnstap", () => {
    const stored = {
      enabled: true,
      message_types: ["auth", "client"],
      target: "tcp" as const,
      host: "siem.example.com",
      port: 6000,
      format: "json" as const,
      sample_rate: 2,
      zones: ["example.com"],
      file_max_mb: 10,
      file_keep: 5,
    };
    expect(dnstapBody(dnstapForm(stored), stored)).toEqual(stored);
    expect(
      dnstapBody({ ...dnstapForm(stored), enabled: false }, stored),
    ).toEqual({ ...stored, enabled: false });
  });

  it("normalises zones and fills the syslog port", () => {
    const body = dnstapBody(
      {
        ...dnstapForm(null),
        enabled: true,
        target: "syslog",
        host: " h ",
        zones: "B.example., a.example  b.example",
      },
      null,
    );
    expect(body?.zones).toEqual(["a.example", "b.example"]);
    expect(body?.port).toBe(514);
    expect(body?.host).toBe("h");
  });

  it("asks for a collector only for a network target", () => {
    const onChange = vi.fn();
    const form = { ...dnstapForm(null), enabled: true };
    const { rerender } = render(
      <DnstapCard
        form={form}
        onChange={onChange}
        disabled={false}
        note={null}
      />,
    );
    expect(screen.queryByLabelText("Collector host")).toBeNull();
    fireEvent.change(screen.getByLabelText("Send to"), {
      target: { value: "tcp" },
    });
    expect(onChange).toHaveBeenCalledWith({ ...form, target: "tcp" });
    rerender(
      <DnstapCard
        form={{ ...form, target: "tcp" }}
        onChange={onChange}
        disabled={false}
        note={null}
      />,
    );
    expect(screen.getByLabelText("Collector host")).toBeTruthy();
    expect(screen.queryByLabelText("File format")).toBeNull();
  });
});
