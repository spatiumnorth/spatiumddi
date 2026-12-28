import type { ControlPlaneOutage } from "@/lib/api";

/** #6608: the 409 that asks before a reboot which takes the control plane
 *  away, or null for any other error. Keyed on ``detail.code``, never on the
 *  message text. */
export function controlPlaneOutage(err: unknown): ControlPlaneOutage | null {
  const res = (
    err as { response?: { status?: number; data?: { detail?: unknown } } }
  )?.response;
  if (res?.status !== 409) return null;
  const body = res.data?.detail as
    | (ControlPlaneOutage & { code?: unknown })
    | undefined;
  return body &&
    typeof body === "object" &&
    body.code === "control_plane_outage"
    ? body
    : null;
}
