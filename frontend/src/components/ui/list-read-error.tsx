import type { ReactNode } from "react";

import { apiErrorStatus, isRefused, listReadErrorMessage } from "@/lib/refusal";
import { cn } from "@/lib/utils";
import { handOffFocusOnRemove } from "./focus-return";

/**
 * Shown where a list would be when its read failed, in place of the list's
 * empty state (#1343). A refusal is told in the page's muted voice, since it
 * is the reader's permissions and not a fault; any other failure reads as an
 * error. Inline, so it sits in whatever cell, paragraph or panel held the
 * empty-state copy.
 */
export function ListReadError({
  error,
  what,
  className,
  onRetry,
}: {
  error: unknown;
  /** What the list holds, as the reader would say it: "users". */
  what: string;
  className?: string;
  /** Adds a "Try again" button, except on a refusal, which asking again
   *  does not change (#6433). */
  onRetry?: () => void;
}) {
  return (
    <span
      className={cn(
        isRefused(error) ? "text-muted-foreground" : "text-destructive",
        className,
      )}
    >
      {listReadErrorMessage(error, what)}
      {onRetry && !isRefused(error) && (
        <>
          {" "}
          <button
            type="button"
            className="underline hover:no-underline"
            onClick={onRetry}
          >
            Try again
          </button>
        </>
      )}
    </span>
  );
}

/**
 * What a detail page shows when it could not read its own record (#6800).
 * "Not found" is only for a record the server says is not there (404, or a 422
 * for an address that names no record); a refusal or a failure is said as
 * such.
 */
export function RecordReadError({
  error,
  what,
  notFound,
}: {
  error: unknown;
  /** The record, as the reader would say it: "this device". */
  what: string;
  notFound: string;
}) {
  const status = apiErrorStatus(error);
  if (!error || status === 404 || status === 422) {
    return <span className="text-destructive">{notFound}</span>;
  }
  return <ListReadError error={error} what={what} />;
}

/**
 * The one way a list page fills the spot where its empty-state copy goes
 * (#1865). `error` is the list query's error: when the read failed, in
 * particular when the server refused the reader (403), it renders
 * {@link ListReadError} in place of `children`, since an empty-state sentence
 * ("No VRFs yet.") over a list the reader may not see is false. With no
 * error it renders `children` untouched, so a list that really is empty
 * still says so.
 *
 * `filtered` (#2616) is for a list that holds rows but hides them all under
 * a search, filter, chip or tag: "No VRFs yet." over a list the filter
 * emptied is false, so it says the filter matches nothing instead, and
 * offers `onClearFilters` when given. The "yet" copy stays for a list that
 * is really empty.
 *
 * `hint` + `gate` (#3885) keep the "click the button" half of an empty state
 * from a reader whose button is disabled.
 *
 * Wrap only the empty branch: the caller has already decided there are no
 * rows to show.
 */
export function ListEmpty({
  error,
  what,
  children,
  className,
  filtered = false,
  onClearFilters,
  hint,
  gate,
}: {
  error: unknown;
  what: string;
  children: ReactNode;
  /**
   * A sentence that tells the reader to use a write button ("Click New X to
   * add one."), drawn after `children` only when `gate` does not disable that
   * button (#3885). Keep `children` true for every reader ("No X yet.").
   */
  hint?: ReactNode;
  /** The `permissionGate(...)` the button named in `hint` spreads. */
  gate?: { disabled?: boolean; title?: string };
  className?: string;
  /** A search, filter, chip or tag is active, so an empty result is not an empty list. */
  filtered?: boolean;
  onClearFilters?: () => void;
}) {
  if (error) {
    return <ListReadError error={error} what={what} className={className} />;
  }
  if (filtered) {
    return (
      <span className={className}>
        No {what} match the current search or filter.
        {onClearFilters && (
          <>
            {" "}
            <button
              type="button"
              onClick={(e) => {
                // The empty state, and this button, go once rows match (#5121).
                handOffFocusOnRemove(e.currentTarget);
                onClearFilters();
              }}
              className="text-primary underline hover:no-underline"
            >
              Clear filters
            </button>
          </>
        )}
      </span>
    );
  }
  return (
    <>
      {children}
      {hint && !gate?.disabled ? <> {hint}</> : null}
    </>
  );
}
