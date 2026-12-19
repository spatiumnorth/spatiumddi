### Fixed

- Edit Zone on a secondary or stub zone, and Edit View on a view that had no forwarders, no longer put back a primary's TSIG key or TLS hostname (or forwarders) another client saved while the dialog was open. The Save now refuses with the usual "changed since this dialog opened" message instead.
