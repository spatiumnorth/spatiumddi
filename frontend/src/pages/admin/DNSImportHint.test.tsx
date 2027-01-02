/**
 * @vitest-environment jsdom
 *
 * The no-credentials server-picker hint is worded by reader (#5611): only a
 * superadmin can open the DNS server modal, so anyone else is not told to.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render } from "@testing-library/react";

const perms = vi.hoisted(() => ({ isSuperadmin: false }));
vi.mock("@/hooks/usePermissions", () => ({
  usePermissions: () => perms,
}));

import { NoCredentialsHint } from "./DNSImportPage";

afterEach(cleanup);

describe("NoCredentialsHint", () => {
  it("points a superadmin at the DNS server modal", () => {
    perms.isSuperadmin = true;
    const { container } = render(<NoCredentialsHint />);
    expect(container.textContent).toContain("open the DNS server modal");
  });

  it("tells anyone else a superadmin adds the credentials", () => {
    perms.isSuperadmin = false;
    const { container } = render(<NoCredentialsHint />);
    expect(container.textContent).not.toContain("DNS server modal");
    expect(container.textContent).toContain(
      "a superadmin adds the credentials",
    );
  });
});
