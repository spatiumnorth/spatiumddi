/**
 * @vitest-environment jsdom
 *
 * The CIDR calculator reads an IPv6 address that ends in an IPv4 one (#6639).
 */
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { CidrCalculatorPage } from "./CidrCalculatorPage";

afterEach(cleanup);

const type = (value: string) => {
  render(<CidrCalculatorPage />);
  fireEvent.change(screen.getByRole("textbox"), { target: { value } });
};

describe("IPv4-suffixed IPv6 input (#6639)", () => {
  it.each([
    ["::ffff:192.0.2.1", "::ffff:c000:201/128"],
    ["64:ff9b::192.0.2.33", "64:ff9b::c000:221/128"],
    ["64:ff9b::192.0.2.0/120", "64:ff9b::c000:200/120"],
    ["1:2:3:4:5:6:192.0.2.1", "1:2:3:4:5:6:c000:201/128"],
  ])("reads %s", (input, network) => {
    type(input);
    expect(screen.queryByText(/Invalid IPv6 address/)).toBeNull();
    expect(screen.getAllByText(network).length).toBeGreaterThan(0);
  });

  it.each([
    "::ffff:192.0.2.256",
    "::ffff:192.0.2",
    "192.0.2.1::",
    "1:2:3:4:5:6:7:192.0.2.1",
  ])("still refuses %s", (input) => {
    type(input);
    expect(screen.getByText(/Invalid IPv6 address/)).toBeTruthy();
  });
});
