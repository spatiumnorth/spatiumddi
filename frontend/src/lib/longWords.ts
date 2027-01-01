/**
 * A column of an auto-layout table is never narrower than its longest word,
 * and `break-words` does not count when that width is worked out, so one
 * pasted link pushes the buttons of every row out of the window (#7056,
 * #7057). `overflow-wrap: anywhere` does count.
 *
 * It is given only to text that holds a long unbroken run: with it on every
 * cell, a crowded table would also break ordinary words in two.
 */
export function breakLongWords(
  text: string | null | undefined,
): string | undefined {
  return text && /\S{30,}/.test(text) ? "[overflow-wrap:anywhere]" : undefined;
}
