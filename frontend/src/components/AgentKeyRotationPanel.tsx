import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { ReauthFields } from "@/components/ReauthFields";
import { FormError } from "@/components/ui/form-error";
import { Modal } from "@/components/ui/modal";
import {
  agentKeyRotationApi,
  type AgentKeyRotationKind,
  formatApiError,
} from "@/lib/api";
import { cn } from "@/lib/utils";

const TITLES = { dns: "DNS", dhcp: "DHCP", lg: "Looking Glass" } as const;

const STATE_LABELS = {
  current: "Current key",
  previous: "Previous key",
  other: "Another key",
  unknown: "Not reported",
} as const;

const buttonCls =
  "rounded-md border bg-background px-3 py-1.5 text-xs hover:bg-accent disabled:opacity-50";

/**
 * Changing an agent pre-shared key (#4738). The key is changed in the
 * deployment, not here: this opens and ends the overlap during which the
 * previous key still registers, and shows which agents have moved.
 */
export function AgentKeyRotationPanel() {
  const [action, setAction] = useState<{
    kind: AgentKeyRotationKind;
    end: boolean;
  } | null>(null);
  const status = useQuery({
    queryKey: ["agent-key-rotation"],
    queryFn: agentKeyRotationApi.status,
    // An agent reports on its heartbeat, so an open overlap is watched live.
    refetchInterval: (q) =>
      q.state.data?.some((k) => k.overlap_open) ? 15_000 : false,
  });

  return (
    // A floor on the width: beside the Settings list on a phone the column is a
    // few characters wide, and scrolling sideways reads better than that.
    <div className="min-w-[15rem] space-y-3">
      <div>
        <h3 className="text-sm font-semibold">Changing a key</h3>
        <p className="mt-1 text-xs text-muted-foreground">
          1. Start a key change here. 2. Change the key on the control plane and
          restart it. 3. Give each agent that does not get it by itself the new
          key and restart it. 4. End the key change, and the previous key stops
          working. Without step 1, a changed key stops the old one at once.
        </p>
      </div>
      {status.isError && (
        <FormError className="text-xs text-destructive">
          {formatApiError(status.error)}
        </FormError>
      )}
      {status.data?.map((k) => (
        <KindCard
          key={k.kind}
          kind={k}
          onStart={() => setAction({ kind: k, end: false })}
          onEnd={() => setAction({ kind: k, end: true })}
        />
      ))}
      {action && (
        <OverlapModal
          // The live row: agents move while the dialog is open.
          kind={
            status.data?.find((k) => k.kind === action.kind.kind) ?? action.kind
          }
          end={action.end}
          onClose={() => setAction(null)}
        />
      )}
    </div>
  );
}

function KindCard({
  kind,
  onStart,
  onEnd,
}: {
  kind: AgentKeyRotationKind;
  onStart: () => void;
  onEnd: () => void;
}) {
  const name = TITLES[kind.kind];
  const behind = kind.agents.filter((a) => a.key_state !== "current").length;
  if (!kind.configured && kind.agents.length === 0) return null;
  return (
    <div className="rounded-lg border bg-card p-3 shadow-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="min-w-0">
          <h4 className="text-sm font-medium">
            {name} <code className="text-xs">{kind.env_var}</code>
          </h4>
          <p className="text-xs text-muted-foreground">
            {!kind.overlap_open
              ? "No key change in progress."
              : !kind.key_changed
                ? "Key change started. Now change the key on the control plane."
                : behind > 0
                  ? `${behind} of ${kind.agents.length} agents have not reported the new key.`
                  : "Every agent has the new key."}
            {kind.overlap_open && kind.opened_at && (
              <>
                {" "}
                Started {new Date(kind.opened_at).toLocaleString()} by{" "}
                {kind.opened_by}.
              </>
            )}
          </p>
        </div>
        {kind.overlap_open ? (
          <button type="button" className={buttonCls} onClick={onEnd}>
            {kind.key_changed ? "End key change" : "Cancel key change"}
            <span className="sr-only"> ({name})</span>
          </button>
        ) : (
          <button
            type="button"
            className={buttonCls}
            onClick={onStart}
            disabled={!kind.configured}
          >
            Start key change<span className="sr-only"> ({name})</span>
          </button>
        )}
      </div>
      {kind.overlap_open && kind.agents.length > 0 && (
        <ul
          aria-label={`${name} agents`}
          className="mt-2 max-h-60 divide-y overflow-y-auto rounded-md border text-xs"
        >
          {kind.agents.map((a) => (
            <li
              key={a.id}
              className="flex items-center justify-between gap-2 px-2 py-1"
            >
              <span className="min-w-0 break-all">{a.name}</span>
              <span
                className={cn(
                  "shrink-0 rounded-full px-1.5 py-0.5 text-[11px] font-medium",
                  a.key_state === "current"
                    ? "bg-emerald-500/10 text-emerald-700 dark:text-emerald-400"
                    : "bg-amber-500/10 text-amber-700 dark:text-amber-400",
                )}
              >
                {STATE_LABELS[a.key_state]}
              </span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

function OverlapModal({
  kind,
  end,
  onClose,
}: {
  kind: AgentKeyRotationKind;
  end: boolean;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [force, setForce] = useState(false);
  const behind = kind.key_changed
    ? kind.agents.filter((a) => a.key_state !== "current")
    : [];
  const run = useMutation({
    mutationFn: () =>
      end
        ? agentKeyRotationApi.end(
            kind.kind,
            force,
            password || undefined,
            totp || undefined,
          )
        : agentKeyRotationApi.open(
            kind.kind,
            password || undefined,
            totp || undefined,
          ),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["agent-key-rotation"] });
      onClose();
    },
  });
  const title = !end
    ? "Start key change"
    : kind.key_changed
      ? "End key change"
      : "Cancel key change";

  return (
    <Modal title={`${title}: ${TITLES[kind.kind]}`} onClose={onClose}>
      <form
        className="space-y-3"
        onSubmit={(e) => {
          e.preventDefault();
          run.mutate();
        }}
      >
        <p className="text-xs text-muted-foreground">
          {!end
            ? `Do this before you change ${kind.env_var}. The key it has now keeps registering agents until you end the change.`
            : kind.key_changed
              ? "The previous key stops registering agents."
              : `${kind.env_var} has not changed, so nothing is affected.`}
        </p>
        {end && behind.length > 0 && (
          <div className="space-y-2 rounded-md border border-amber-500/50 bg-amber-500/10 p-2 text-xs">
            <p>
              Not on the current key: {behind.map((a) => a.name).join(", ")}.
              Such an agent keeps running, but after this it can register again
              only with the key the control plane has now.
            </p>
            <label className="flex items-center gap-2 font-medium">
              <input
                type="checkbox"
                checked={force}
                onChange={(e) => setForce(e.target.checked)}
              />
              End anyway
            </label>
          </div>
        )}
        <ReauthFields
          password={password}
          onPassword={setPassword}
          totp={totp}
          onTotp={setTotp}
          autoFocus
        />
        {run.isError && (
          <FormError className="text-xs text-destructive">
            {formatApiError(run.error)}
          </FormError>
        )}
        <div className="flex justify-end gap-2">
          <button type="button" className={buttonCls} onClick={onClose}>
            Close
          </button>
          <button
            type="submit"
            disabled={
              run.isPending ||
              (!password && !totp) ||
              (end && behind.length > 0 && !force)
            }
            className="rounded-md bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
          >
            {title}
          </button>
        </div>
      </form>
    </Modal>
  );
}
