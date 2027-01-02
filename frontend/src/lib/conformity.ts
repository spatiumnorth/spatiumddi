/**
 * The share of what was judged that passed, as a whole percentage, or null
 * when nothing was judged.
 *
 * "Not applicable" is no part of it (#6796): a policy that reaches every
 * address gives that answer for each one it has nothing to say about, so a
 * framework without a single failure read "1%". 100 is kept for "all of it
 * passed": 299 of 300 is 99.
 */
export function passRate(counts: {
  pass_count: number;
  warn_count: number;
  fail_count: number;
}): number | null {
  const judged = counts.pass_count + counts.warn_count + counts.fail_count;
  if (judged === 0) return null;
  if (counts.pass_count === judged) return 100;
  return Math.min(99, Math.round((counts.pass_count / judged) * 100));
}

/** The rate as it is drawn: a dash when nothing was judged. */
export function passRateText(rate: number | null): string {
  return rate === null ? "—" : `${rate}%`;
}
