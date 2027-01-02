### Changed

- **Email targets now check the mail server's certificate.** With
  STARTTLS or SSL/TLS, the certificate must chain to a trusted CA, be in
  date and name the SMTP Host, over TLS 1.2 or newer. An email target
  has a CA Certificate field for a private CA; changing or clearing it
  on a target with a stored password asks for the password again. A
  failed check is named on **Test** and in the logs.
  **Upgrade note:** mail through a relay with a self-signed or
  private-CA certificate, or one reached by a name or IP address its
  certificate does not list, stops after the upgrade. Paste the CA (for
  a self-signed certificate, the certificate itself) into the target's
  CA Certificate field, entering the SMTP password again in the same
  save, or set SMTP Host to a name the certificate lists. Then run
  **Test** on each email target.
