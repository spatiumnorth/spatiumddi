import { AlertTriangle } from "lucide-react";

/** Before Apply: restoring an Exclude-secrets archive leaves nobody able to
 *  sign in. The operator must tick the box to enable Apply. */
export function SecretsExcludedNotice({
  ack,
  onAck,
}: {
  ack: boolean;
  onAck: (v: boolean) => void;
}) {
  return (
    <div
      role="alert"
      className="rounded-md border border-red-500/40 bg-red-500/5 px-3 py-2 text-xs text-red-700 dark:text-red-300"
    >
      <div className="flex items-start gap-2">
        <AlertTriangle className="mt-0.5 h-3.5 w-3.5 flex-shrink-0" />
        <div className="space-y-2">
          <div>
            <strong>
              This is an Exclude-secrets archive: nobody can sign in after it is
              restored.
            </strong>{" "}
            Every local password, session and API token in it was cleared, and
            the restore replaces this install&rsquo;s own users with them, so
            you will be signed out and no account will work until a password is
            reset by hand outside the console (the password-reset recipe in the
            troubleshooting guide; on the appliance or Helm, run it inside the
            api container or pod). The pre-restore safety dump cannot be rolled
            back from the console either.
          </div>
          <label className="flex items-start gap-2">
            <input
              type="checkbox"
              checked={ack}
              onChange={(e) => onAck(e.target.checked)}
              className="mt-0.5"
            />
            <span>
              I understand nobody can sign in after this restore until a
              password is reset by hand.
            </span>
          </label>
        </div>
      </div>
    </div>
  );
}
