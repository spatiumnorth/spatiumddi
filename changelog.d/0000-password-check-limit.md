### Fixed

- Every password check inside a session now follows the same attempt limit and audit rule. Change password, appliance delete, permanent delete and factory reset take 5 wrong passwords per 15 minutes per account, shared with the other password prompts, then answer "Too many incorrect attempts. Try again in N minute(s)." Each wrong password is written to the audit log.
- The limit on password and authenticator checks now holds when many requests arrive at the same moment, and several correct confirmations sent together are all accepted.
- With account lockout on, wrong passwords sent to the sign-in page at the same moment are now counted one at a time, so the account locks at the configured number.
