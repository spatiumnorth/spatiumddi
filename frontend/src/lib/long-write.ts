/**
 * A bulk write over many addresses can outlast the web server's 60 s. The 504
 * is the web server giving up, not the API: the request goes on and commits
 * all of it or none of it (#6334). So the dialog reads the lists again and
 * says so, instead of "failed".
 */
export const WORK_GOES_ON =
  "The web server stopped waiting, but the server is still working on this. " +
  "Do not run it again: the list is read again by itself, or reload the page " +
  "in a minute or two.";

/** When to read the lists again after the 504, in milliseconds. */
const REREAD_AFTER_MS = [0, 20_000, 60_000, 180_000];

/** True when `err` is that 504; `reread` then runs now and a few times more. */
export function workGoesOn(err: unknown, reread: () => void): boolean {
  const status = (err as { response?: { status?: number } })?.response?.status;
  if (status !== 504) return false;
  for (const delay of REREAD_AFTER_MS) setTimeout(reread, delay);
  return true;
}
