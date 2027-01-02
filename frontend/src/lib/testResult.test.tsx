/**
 * @vitest-environment jsdom
 */
import { act, renderHook } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { sameSettings, useTestResult } from "@/lib/testResult";

describe("useTestResult (#6390)", () => {
  const setup = () =>
    renderHook(({ s }) => useTestResult<string>(s), {
      initialProps: { s: { host: "a", key: "k" } as Record<string, string> },
    });

  it("shows the answer only while the settings are the tested ones", () => {
    const { result, rerender } = setup();
    act(() => result.current[2]());
    act(() => result.current[1]("ok"));
    expect(result.current[0]).toBe("ok");
    rerender({ s: { host: "b", key: "k" } });
    expect(result.current[0]).toBeNull();
    // Put back, the answer is about these settings again.
    rerender({ s: { key: "k", host: "a" } });
    expect(result.current[0]).toBe("ok");
  });

  it("follows settings that the test itself changes", () => {
    const { result, rerender } = setup();
    act(() => result.current[2]());
    act(() => result.current[1]("ok", (t) => ({ ...t, key: "minted" })));
    rerender({ s: { host: "a", key: "minted" } });
    expect(result.current[0]).toBe("ok");
  });

  it("compares without regard to key order or absent values", () => {
    expect(sameSettings({ a: 1, b: undefined }, { a: 1 })).toBe(true);
    expect(sameSettings({ a: 1, b: 2 }, { b: 2, a: 1 })).toBe(true);
    expect(sameSettings(["a"], ["b"])).toBe(false);
  });
});
