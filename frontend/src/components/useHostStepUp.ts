import { useState } from "react";

import type { StepUpFields } from "@/lib/api";
import { isStepUpRequired, stepUpBody } from "@/lib/stepup";

/**
 * The password or code for a host settings save. Whether a save needs one
 * depends on what is stored, so the section saves without it, learns from the
 * server's answer, and asks.
 */
export function useHostStepUp() {
  const [needed, setNeeded] = useState(false);
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const body: StepUpFields = needed ? stepUpBody(password, totp) : {};
  return {
    needed,
    body,
    fields: { password, onPassword: setPassword, totp, onTotp: setTotp },
    /** True when ``err`` is the server asking; the fields are then shown. */
    asked(err: unknown): boolean {
      if (!isStepUpRequired(err)) return false;
      setNeeded(true);
      return true;
    },
    reset() {
      setNeeded(false);
      setPassword("");
      setTotp("");
    },
  };
}
