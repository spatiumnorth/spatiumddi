### Fixed

- "Test Connection" in the Windows DNS and Windows DHCP server dialogs now tests the WinRM port, transport and TLS boxes the dialog shows, instead of the stored ones when no user name or password was typed. Where the stored password may not be used for what the dialog shows, the password is asked for and the stored user name is used with it. The FortiGate test likewise uses the VDOM and "Verify TLS certificate" shown, the CA bundle typed in the box, and, with a newly typed token and the box left blank, the stored CA bundle.
