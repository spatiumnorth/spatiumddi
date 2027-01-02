import { describe, expect, it } from "vitest";
import { displayHost } from "./host-display";

describe("displayHost (#5675)", () => {
  it("shows the typed hostname case in front of the zone", () => {
    expect(displayHost("WEB01", "web01.example.com")).toBe("WEB01.example.com");
  });
  it("keeps a mixed-case multi-label hostname", () => {
    expect(displayHost("Lab.Printer-3", "lab.printer-3.corp.example")).toBe(
      "Lab.Printer-3.corp.example",
    );
  });
  it("leaves the zone part as DNS has it", () => {
    expect(displayHost("Web01", "web01.Example.COM")).toBe("Web01.Example.COM");
  });
  it("falls back to fqdn when it does not start with the hostname", () => {
    expect(displayHost("WEB01", "other.example.com")).toBe("other.example.com");
  });
  it("does not match a hostname that is only a prefix of the first label", () => {
    expect(displayHost("WEB", "web01.example.com")).toBe("web01.example.com");
  });
  it("shows the hostname alone when there is no fqdn", () => {
    expect(displayHost("WEB01", null)).toBe("WEB01");
  });
  it("shows fqdn when there is no hostname", () => {
    expect(displayHost(null, "web01.example.com")).toBe("web01.example.com");
    expect(displayHost(undefined, undefined)).toBe("");
  });
});
