/**
 * What a "reboot this node" question says about an OS upgrade being written
 * to its other slot (#6220, #6238). The reboot stays possible in every state.
 */
import { useQuery } from "@tanstack/react-query";
import { applianceSystemApi } from "@/lib/api";

type UpgradeState = "running" | "idle" | "checking" | "unknown";

const TEXT: Record<UpgradeState, string | null> = {
  running:
    "An OS upgrade is running on this node. Rebooting now stops it, and you will have to schedule it again.",
  idle: null,
  checking: "Checking whether an OS upgrade is running on this node…",
  unknown:
    "Could not read whether an OS upgrade is running on this node. If one is, rebooting now stops it, and you will have to schedule it again.",
};

/** The live region is there before its text, so an upgrade that starts while
 *  the question is open is announced. Spans: a caller's message is one. */
export function RebootUpgradeNotice({ state }: { state: UpgradeState }) {
  return (
    <span role="status" className="block">
      {TEXT[state] && (
        <span className="mt-2 block text-sm text-amber-700 dark:text-amber-300">
          {TEXT[state]}
        </span>
      )}
    </span>
  );
}

/** For the node serving this page, which is the one the local reboot acts
 *  on. Render it inside the question, so that it reads only while asked. */
export function LocalRebootUpgradeNotice() {
  const info = useQuery({
    queryKey: ["appliance", "system", "info"],
    queryFn: applianceSystemApi.info,
    // An answer cached from before the question was asked is not "now".
    staleTime: 0,
    refetchOnMount: "always",
    refetchInterval: 3_000,
  });
  let state: UpgradeState = "unknown";
  // On a multi-node control plane each read is answered by whichever node the
  // Service picks, so there is no "this node" to speak for, and the local
  // reboot is refused there (#3011).
  if (info.data?.reboot_available === false) state = "idle";
  else if (!info.isError) {
    if (!info.isFetchedAfterMount) state = "checking";
    else if (info.data?.upgrade_running === true) state = "running";
    else if (info.data?.upgrade_running === false) state = "idle";
  }
  return <RebootUpgradeNotice state={state} />;
}
