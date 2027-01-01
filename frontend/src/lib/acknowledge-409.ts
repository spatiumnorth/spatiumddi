/** The sentence of a 409 that the request can acknowledge, or null for any
 *  other error. Keyed on ``detail.code``, never on the message text. */
export function acknowledgeAsk(err: unknown, code: AskCode): string | null {
  const res = (
    err as { response?: { status?: number; data?: { detail?: unknown } } }
  )?.response;
  if (res?.status !== 409) return null;
  const body = res.data?.detail as
    | { code?: unknown; message?: unknown }
    | undefined;
  return body?.code === code && typeof body.message === "string"
    ? body.message
    : null;
}

/** #7379: a server group would be left without a working server. */
export const GROUP_LEFT_WITHOUT_SERVER = "group_left_without_server";
/** #7378: clients that no DNS view matches would be refused. */
export const VIEW_CLIENTS_REFUSED = "view_clients_refused";
export type AskCode =
  | typeof GROUP_LEFT_WITHOUT_SERVER
  | typeof VIEW_CLIENTS_REFUSED;
