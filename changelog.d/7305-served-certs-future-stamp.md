### Fixed

- A copy of the served certificates stamped in the future (the control plane's clock was ahead) is now rewritten, so a control-plane node that relies on it is no longer refused. The Web UI Certificate page warns, in the certificate dialogs and before Activate, when a new certificate would lock remote appliances out because the appliance CA cannot vouch for it (#7305).
