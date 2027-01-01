import { useState } from "react";

import { StepUpSection } from "@/components/StepUpSection";
import { Modal } from "@/components/ui/modal";
import { formatApiError, type StepUpFields } from "@/lib/api";
import { stepUpBody } from "@/lib/stepup";

/**
 * Approve, or re-authorize, an appliance. An approved appliance is handed the
 * install's agent keys, so the operator confirms with their password or an
 * authenticator code.
 */
export function ApprovalModal({
  hostname,
  reauthorize,
  pending,
  error,
  onConfirm,
  onClose,
}: {
  hostname: string;
  reauthorize: boolean;
  pending: boolean;
  error: unknown;
  onConfirm: (stepUp: StepUpFields) => void;
  onClose: () => void;
}) {
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const verb = reauthorize ? "Re-authorize" : "Approve";
  return (
    <Modal title={`${verb} ${hostname}`} onClose={onClose}>
      <form
        className="space-y-3"
        onSubmit={(e) => {
          e.preventDefault();
          onConfirm(stepUpBody(password, totp));
        }}
      >
        <StepUpSection
          reason="An approved appliance is handed this install's agent keys. Confirm that it is you."
          password={password}
          onPassword={setPassword}
          totp={totp}
          onTotp={setTotp}
        />
        {error ? (
          <p role="alert" className="text-xs text-destructive">
            {formatApiError(error)}
          </p>
        ) : null}
        <div className="flex flex-wrap justify-end gap-2">
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={pending || (!password && !totp)}
            className="rounded-md bg-primary px-3 py-1.5 text-sm font-medium text-primary-foreground hover:bg-primary/90 disabled:opacity-40"
          >
            {pending ? "Working…" : verb}
          </button>
        </div>
      </form>
    </Modal>
  );
}
