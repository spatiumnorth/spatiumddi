import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import config from "../../tailwind.config";

const css = readFileSync(new URL("../index.css", import.meta.url), "utf8");

type Rgb = [number, number, number];

function vars(selector: string): Record<string, Rgb> {
  const start = css.indexOf(`${selector} {`);
  const block = css.slice(start, css.indexOf("}", start));
  const out: Record<string, Rgb> = {};
  for (const m of block.matchAll(/--([\w-]+):\s*([\d.]+) ([\d.]+)% ([\d.]+)%/g))
    out[m[1]] = rgb(Number(m[2]), Number(m[3]) / 100, Number(m[4]) / 100);
  return out;
}

function rgb(h: number, s: number, l: number): Rgb {
  const a = s * Math.min(l, 1 - l);
  const f = (n: number) => {
    const k = (n + h / 30) % 12;
    return l - a * Math.max(-1, Math.min(k - 3, 9 - k, 1));
  };
  return [f(0), f(8), f(4)];
}

const over = (top: Rgb, under: Rgb, alpha: number): Rgb =>
  top.map((v, i) => v * alpha + under[i] * (1 - alpha)) as Rgb;

function luminance([r, g, b]: Rgb): number {
  const lin = (v: number) =>
    v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
  return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
}

function contrast(a: Rgb, b: Rgb): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

describe("error text can be read (#6708)", () => {
  it("is what text-destructive draws", () => {
    const textColor = config.theme?.extend?.textColor as {
      destructive: { DEFAULT: string };
    };
    expect(textColor.destructive.DEFAULT).toBe("hsl(var(--destructive-text))");
  });

  it.each([":root", ".dark"])("is 4.5 to 1 or better in %s", (theme) => {
    const v = vars(theme);
    for (const surface of ["background", "card", "popover", "muted", "accent"])
      // The error boxes tint their surface with the fill colour.
      for (const tint of surface === "muted" || surface === "accent"
        ? [0, 0.05]
        : [0, 0.05, 0.1, 0.15, 0.2]) {
        const under = over(v.destructive, v[surface], tint);
        expect(
          contrast(v["destructive-text"], under),
          `${surface} with a ${tint} tint`,
        ).toBeGreaterThanOrEqual(4.5);
      }
  });
});
