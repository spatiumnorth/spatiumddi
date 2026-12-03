### Fixed

- **Appliance supervisor certificates renew themselves (#5175).** A
  supervisor certificate (90 days) was never renewed, so an appliance
  that had been paired for three months fell off the control plane with
  a bare 403. The control plane now re-signs the certificate on the
  appliance's heartbeat once 30 days or fewer remain, and the supervisor
  installs it from the response. Fleet shows each appliance's
  certificate expiry with a warning inside the window. A heartbeat with
  an expired certificate is still refused with 403 but now carries the
  code `supervisor_cert_expired`, which the supervisor logs as an error
  (without counting it as a revocation).
