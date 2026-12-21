import { useState } from "react";
import { RefreshCw } from "lucide-react";

import { Modal } from "@/components/ui/modal";
import { Field } from "@/components/ui/field";
import { FormError } from "@/components/ui/form-error";
import { ReauthFields } from "@/components/ReauthFields";
import { formatApiError } from "@/lib/api";

const inputCls =
  "w-full rounded-md border bg-background px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-ring";

export interface RotationStepUpValues {
  stepup_password: string | null;
  stepup_totp_code: string | null;
}

/**
 * Rotation policy + "rotate now" for one API token or webhook signing secret
 * (#4738). The rule it states to the operator is the point of the feature:
 * the old value keeps working through the overlap window, so nothing breaks
 * while the new one is handed over.
 *
 * The caller owns the API calls and what to show afterwards (the new value is
 * returned once and is shown in the caller's own reveal dialog); this dialog
 * closes itself through ``onClose`` once a callback resolves.
 */
export function SecretRotationModal({
  title,
  subject,
  noun,
  initialDays,
  initialOverlap,
  nextRotationAt,
  overlapEndsAt,
  pickupPending,
  alreadyRotated = false,
  needsStepup,
  onSavePolicy,
  onRotate,
  onCollect,
  onClose,
}: {
  title: string;
  subject: string;
  /** "token" or "signing secret". */
  noun: string;
  initialDays: number | null;
  initialOverlap: number;
  nextRotationAt: string | null;
  overlapEndsAt: string | null;
  pickupPending: boolean;
  /** The token was already replaced: only the policy-free collect remains. */
  alreadyRotated?: boolean;
  /** Rotate / collect ask for the owner's password or TOTP. */
  needsStepup: boolean;
  onSavePolicy: (days: number | null, overlap: number) => Promise<unknown>;
  onRotate: (overlap: number, stepup: RotationStepUpValues) => Promise<void>;
  onCollect: (stepup: RotationStepUpValues) => Promise<void>;
  onClose: () => void;
}) {
  const [scheduled, setScheduled] = useState(initialDays !== null);
  const [days, setDays] = useState(String(initialDays ?? 90));
  const [overlap, setOverlap] = useState(String(initialOverlap));
  const [stepPassword, setStepPassword] = useState("");
  const [stepTotp, setStepTotp] = useState("");
  const [busy, setBusy] = useState<"save" | "rotate" | "collect" | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  const daysN = Number(days);
  const overlapN = Number(overlap);
  const daysOk =
    !scheduled || (Number.isInteger(daysN) && daysN >= 1 && daysN <= 3650);
  const overlapOk =
    Number.isInteger(overlapN) && overlapN >= 1 && overlapN <= 90;
  const stepup: RotationStepUpValues = {
    stepup_password: stepPassword || null,
    stepup_totp_code: stepTotp || null,
  };
  const stepupMissing = needsStepup && !stepPassword && !stepTotp;

  async function run(
    kind: "save" | "rotate" | "collect",
    fn: () => Promise<unknown>,
  ) {
    setBusy(kind);
    setError(null);
    setSaved(false);
    try {
      await fn();
      if (kind === "save") setSaved(true);
      else onClose();
    } catch (e) {
      setError(formatApiError(e, "Request failed"));
    } finally {
      setBusy(null);
    }
  }

  return (
    <Modal title={title} onClose={onClose}>
      <div className="space-y-4">
        <p className="text-sm text-muted-foreground">
          <strong className="text-foreground">{subject}</strong>: a rotation
          issues a new {noun} and keeps the old one working for the overlap
          window, so nothing that still uses it breaks while the new one is
          handed over.
        </p>

        {pickupPending && (
          <div
            role="status"
            className="rounded-md border border-amber-500/40 bg-amber-500/5 px-3 py-2 text-xs text-amber-700 dark:text-amber-300"
          >
            A scheduled rotation issued a new {noun} that has not been
            collected. It is shown once.
            {overlapEndsAt && (
              <>
                {" "}
                The old one stops {new Date(overlapEndsAt).toLocaleString()}.
              </>
            )}
          </div>
        )}
        {!pickupPending && overlapEndsAt && (
          <p className="text-xs text-muted-foreground">
            Overlap open: the old {noun} stops{" "}
            {new Date(overlapEndsAt).toLocaleString()}.
          </p>
        )}

        {!alreadyRotated && (
          <form
            className="space-y-3"
            onSubmit={(e) => {
              e.preventDefault();
              void run("save", () =>
                onSavePolicy(scheduled ? daysN : null, overlapN),
              );
            }}
          >
            <label className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={scheduled}
                onChange={(e) => setScheduled(e.target.checked)}
              />
              Rotate on a schedule
            </label>
            {scheduled && (
              <Field label="Rotate every (days)" hint="1 to 3650.">
                <input
                  type="number"
                  min={1}
                  max={3650}
                  className={inputCls}
                  value={days}
                  onChange={(e) => setDays(e.target.value)}
                />
              </Field>
            )}
            <Field
              label="Overlap window (days)"
              hint={`How long the old ${noun} keeps working after a rotation. 1 to 90.`}
            >
              <input
                type="number"
                min={1}
                max={90}
                className={inputCls}
                value={overlap}
                onChange={(e) => setOverlap(e.target.value)}
              />
            </Field>
            {scheduled && nextRotationAt && (
              <p className="text-xs text-muted-foreground">
                Next rotation: {new Date(nextRotationAt).toLocaleString()}
              </p>
            )}
            <div className="flex items-center justify-end gap-2">
              {saved && (
                <span role="status" className="text-xs text-emerald-600">
                  Saved
                </span>
              )}
              <button
                type="submit"
                disabled={busy !== null || !daysOk || !overlapOk}
                className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted disabled:opacity-50"
              >
                {busy === "save" ? "Saving…" : "Save policy"}
              </button>
            </div>
          </form>
        )}

        <div className="space-y-3 border-t pt-3">
          {needsStepup && (
            <>
              <p className="text-xs text-muted-foreground">
                Confirm it's you to {pickupPending ? "collect" : "rotate"}.
              </p>
              <ReauthFields
                password={stepPassword}
                onPassword={setStepPassword}
                totp={stepTotp}
                onTotp={setStepTotp}
              />
            </>
          )}
          <div className="flex flex-wrap justify-end gap-2">
            {pickupPending && (
              <button
                type="button"
                disabled={busy !== null || stepupMissing}
                onClick={() => void run("collect", () => onCollect(stepup))}
                className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
              >
                {busy === "collect" ? "Collecting…" : `Collect new ${noun}`}
              </button>
            )}
            {!alreadyRotated && (
              <button
                type="button"
                disabled={busy !== null || stepupMissing || !overlapOk}
                onClick={() =>
                  void run("rotate", () => onRotate(overlapN, stepup))
                }
                className="inline-flex items-center gap-1 rounded-md border px-3 py-1.5 text-sm hover:bg-muted disabled:opacity-50"
              >
                <RefreshCw className="h-3.5 w-3.5" />
                {busy === "rotate" ? "Rotating…" : "Rotate now"}
              </button>
            )}
          </div>
        </div>

        {error && (
          <FormError className="text-xs text-destructive">{error}</FormError>
        )}
        <div className="flex justify-end">
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
          >
            Close
          </button>
        </div>
      </div>
    </Modal>
  );
}
