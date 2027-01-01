/**
 * @vitest-environment jsdom
 */
import { useState } from "react";
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";

import { ListInput } from "./list-input";

afterEach(cleanup);

let stored: string[] = [];
function Harness({ separator }: { separator?: RegExp }) {
  const [list, setList] = useState<string[]>(["openid"]);
  stored = list;
  return (
    <>
      <ListInput
        aria-label="list"
        value={list}
        onChange={setList}
        separator={separator}
        joinWith={separator ? " " : ", "}
      />
      <button onClick={() => setList(["reset"])}>Reset</button>
    </>
  );
}

describe("ListInput (#6586)", () => {
  it("keeps the separator while the next entry is typed", async () => {
    render(<Harness />);
    const box = screen.getByLabelText("list") as HTMLInputElement;
    await userEvent.type(box, ", offline_access");
    expect(box.value).toBe("openid, offline_access");
    expect(stored).toEqual(["openid", "offline_access"]);
    await userEvent.click(screen.getByRole("button", { name: "Reset" }));
    expect(box.value).toBe("reset");
  });

  it("takes a blank as the separator", async () => {
    render(<Harness separator={/\s+/} />);
    await userEvent.type(screen.getByLabelText("list"), " offline_access");
    expect(stored).toEqual(["openid", "offline_access"]);
  });
});
