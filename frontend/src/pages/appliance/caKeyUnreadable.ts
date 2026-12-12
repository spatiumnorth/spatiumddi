const CODE = "appliance_ca_key_unreadable";

/** The coded refusal (#5169) Approve / Re-key answer when the stored CA key
 * cannot be decrypted, or null for any other error. */
export function caKeyUnreadable(
  err: unknown,
): { message: string; docs?: string } | null {
  const detail = (err as { response?: { data?: { detail?: unknown } } })
    ?.response?.data?.detail as
    | { code?: string; message?: string; docs?: string }
    | undefined;
  if (detail && typeof detail === "object" && detail.code === CODE) {
    return { message: detail.message ?? CODE, docs: detail.docs };
  }
  return null;
}
