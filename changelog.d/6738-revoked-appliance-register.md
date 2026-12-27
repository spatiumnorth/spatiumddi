### Fixed

- **A revoked appliance is now told it is revoked when it registers again (#6738).** Registering with a fresh pairing code after a revoke, or polling, answered 500 "Internal Server Error", replaced the appliance's session token, and left the appliance retrying with nothing to say why. Both now answer 403 "revoked" and change nothing, the pairing code is not used up, and the appliance keeps its identity and shows on its console how to get back: **Re-authorize** it on the Fleet page, or delete it there for good and pair it again.
