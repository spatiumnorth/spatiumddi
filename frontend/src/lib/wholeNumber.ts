/**
 * Reading a whole number out of a box that takes any text (#6434, the rule of
 * #1991).
 *
 * `Number("9k")` is NaN and JSON sends NaN as null, which is what an empty box
 * sends, so the typo was saved as blank with no error. `parseInt` is no better:
 * it reads "53x" as 53. So anything that is not plain digits inside the bounds
 * is refused in words, and only an empty box is `null`.
 *
 * Throws the sentence to show, for a `mutationFn` or a `try` that already puts
 * an error's message on screen.
 */
export function readWholeNumber(
  label: string,
  text: string,
  min: number,
  max: number = Number.MAX_SAFE_INTEGER,
): number | null {
  const t = text.trim();
  if (t === "") return null;
  const n = Number(t);
  if (!/^\d+$/.test(t) || n < min || n > max) {
    const range =
      max === Number.MAX_SAFE_INTEGER
        ? `, ${min} or higher`
        : ` from ${min} to ${max}`;
    throw new Error(`${label} must be a whole number${range}.`);
  }
  return n;
}
