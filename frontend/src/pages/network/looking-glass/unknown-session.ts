import { humanTime } from "../_shared";

/** Why a session's state is "unknown": nobody sees it, because its collector
 *  does not report (#6995). Then what was reported last, if anything was.
 *  Null when the collector does report: then "unknown" is its own word. */
export function whyUnknown(
  collector: {
    name: string;
    status: string;
    enabled: boolean;
    last_seen_at: string | null;
  },
  lastReportedState: string | null,
): string | null {
  if (collector.enabled && collector.status === "active") return null;
  const why = collector.enabled
    ? `Collector ${collector.name} does not report (last contact ${humanTime(collector.last_seen_at)}).`
    : `Collector ${collector.name} is disabled.`;
  return lastReportedState
    ? `${why} Last reported state: ${lastReportedState}.`
    : why;
}
