import { useState } from "react";
import { useMutation } from "@tanstack/react-query";

import { ConfirmModal } from "@/components/ui/confirm-modal";
import { applianceApprovalApi, formatApiError } from "@/lib/api";
import { caKeyUnreadable } from "./caKeyUnreadable";

/** Banner for an unreadable CA key, with the superadmin "Regenerate appliance
 * CA" recovery behind a confirm. Renders nothing for other errors. */
export function CaKeyUnreadableNotice({
  error,
  isSuperadmin,
  onRegenerated,
}: {
  error: unknown;
  isSuperadmin: boolean;
  onRegenerated?: () => void;
}) {
  const [confirming, setConfirming] = useState(false);
  const regen = useMutation({
    mutationFn: () => applianceApprovalApi.regenerateCa(),
    onSuccess: () => {
      setConfirming(false);
      onRegenerated?.();
    },
  });
  const info = caKeyUnreadable(error);
  if (!info && !regen.isSuccess) return null;
  if (regen.isSuccess) {
    return (
      <div
        role="status"
        className="rounded-md border border-emerald-500/40 bg-emerald-500/10 p-3 text-sm"
      >
        <p>
          Appliance CA regenerated and {regen.data.resigned} appliance
          certificate(s) re-signed. Supervisors pick up the new certificate on
          their next heartbeat.
        </p>
        {regen.data.offline.length > 0 && (
          <p className="mt-2">
            Remote appliances not heard from recently. One that does not show a
            new heartbeat on the Fleet page needs <code>sudo spatium-pair</code>{" "}
            on its own console: <strong>{regen.data.offline.join(", ")}</strong>
          </p>
        )}
        {regen.data.skipped_hostnames.length > 0 && (
          <p className="mt-2">
            Skipped (no stored public key), re-pair these:{" "}
            <strong>{regen.data.skipped_hostnames.join(", ")}</strong>
          </p>
        )}
      </div>
    );
  }
  return (
    <>
      <div
        role="alert"
        className="rounded-md border border-rose-500/40 bg-rose-500/10 p-3 text-sm text-rose-700 dark:text-rose-300"
      >
        <p>{info?.message}</p>
        {isSuperadmin && (
          <button
            type="button"
            onClick={() => setConfirming(true)}
            className="mt-2 rounded-md border border-rose-500/50 px-2 py-1 text-xs font-medium hover:bg-rose-500/10"
          >
            Regenerate appliance CA…
          </button>
        )}
      </div>
      {confirming && (
        <ConfirmModal
          open
          title="Regenerate the appliance CA?"
          tone="destructive"
          message={
            <>
              <p className="text-sm">
                A new CA replaces the current one and every approved appliance's
                certificate is re-signed in one step. Supervisors adopt the new
                certificate and CA chain on their next heartbeat; a few seconds
                of refused proxy-channel calls are expected. A remote appliance
                that is offline, or that no longer trusts the certificate the
                control plane serves, cannot take the new CA by itself: run{" "}
                <code>sudo spatium-pair</code> on its console.
              </p>
              <p className="mt-2 text-xs text-muted-foreground">
                This cannot be undone from the UI. Take a backup first.
              </p>
            </>
          }
          confirmLabel="Regenerate CA"
          requireCheckboxLabel="I understand and have a backup"
          loading={regen.isPending}
          error={regen.error ? formatApiError(regen.error, "Failed") : null}
          onConfirm={() => regen.mutate()}
          onClose={() => {
            setConfirming(false);
            regen.reset();
          }}
        />
      )}
    </>
  );
}
