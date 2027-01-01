/**
 * An add box is emptied at the press, not by the answer (#6914): what is
 * typed while the add runs belongs to the next one. A refused add puts its
 * value back, unless something has been typed since.
 */
export const putBack = (sent: string | undefined) => (now: string) =>
  now || (sent ?? "");
