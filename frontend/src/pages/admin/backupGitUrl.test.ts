import { describe, expect, it } from "vitest";
import { urlKindOf } from "./backupGitUrl";

// Cases mirror backend _url_kind (#5830).
describe("urlKindOf", () => {
  it.each([
    ["https://host/r.git", "https"],
    ["HTTPS://host/r.git", "https"],
    ["https://user@host:8443/r.git", "https"],
    ["https://[2001:db8::1]:8443/r.git", "https"],
    ["  https://host/r.git  ", "https"],
    ["ssh://host/r.git", "ssh"],
    ["ssh://git@host:2222/r.git", "ssh"],
    ["ssh://git@[2001:db8::1]:22/r.git", "ssh"],
    ["git@host:r.git", "ssh"],
    ["git@host.example.com:org/r.git", "ssh"],
    ["http://host/r.git", ""],
    ["file:///tmp/r", ""],
    ["/tmp/r", ""],
    ["host:r.git", ""],
    ["git@host://r.git", ""],
    ["git@[::1]:r.git", ""],
    ["-oProxyCommand@h:x", ""],
    ["git@host:r .git", ""],
    ["", ""],
  ])("%s -> %s", (url, kind) => {
    expect(urlKindOf(url)).toBe(kind);
  });
});
