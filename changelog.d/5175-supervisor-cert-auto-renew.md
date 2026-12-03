### Fixed

- **Appliance supervisor certificates renew themselves (#5175).** A
  supervisor certificate (90 days) was never renewed, so after 90 days
  every request that needs it (the kubeapi proxy, packet-capture
  uploads, a cluster join token) was refused. The control plane now
  re-signs the certificate on the appliance's heartbeat once 30 days or
  fewer remain, and the supervisor installs it from the response; an
  appliance whose certificate expired while it was offline is renewed on
  its first heartbeat back. Fleet shows each appliance's certificate
  expiry, with a warning inside the window. A heartbeat whose
  certificate has expired and whose session token does not verify either
  is refused with the code `supervisor_cert_expired`, which the
  supervisor logs as an error without counting it as a revocation; a
  deleted or revoked appliance is still answered as one.
