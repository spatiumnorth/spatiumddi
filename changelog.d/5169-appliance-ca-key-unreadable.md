### Fixed

- Approve and Re-key no longer fail with a 500 when the appliance CA's private key cannot be decrypted: they answer a clear `appliance_ca_key_unreadable` error (Fleet shows it), and a superadmin can now regenerate the appliance CA, which re-signs every approved appliance in one step and is audited. A new Diagnostics check (`GET /diagnostics/undecryptable-secrets`) lists the encrypted columns this install's keys cannot read. (#5169)
