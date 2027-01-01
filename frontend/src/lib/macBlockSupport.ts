/** #7468 — what is said where a server is never told of a MAC block. */
export function macBlockNotEnforcedText(names: string[]) {
  return `MAC blocks are not enforced by ${names.join(", ")}: SpatiumDDI does not send them to a FortiGate. Block the device on the FortiGate itself.`;
}
