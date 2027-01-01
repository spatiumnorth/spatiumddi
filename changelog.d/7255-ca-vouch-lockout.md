### Fixed

- **Appliance:** a control-plane node's supervisor no longer stays locked out when the appliance CA cannot vouch for the control plane's certificate (unreadable CA key, regenerated or restored CA): it reads the served certificate from its own cluster. A self-signed Web UI certificate is no longer re-made while a remote appliance could not verify the new one, the CA regenerate dialog says which appliances need `spatium-pair`, and a wrong clock is no longer reported as an expired certificate. (#7255)
- **Backup restore:** restoring onto a rebuilt control plane keeps the backup's appliance CA when that is what lets remote appliances reconnect, and otherwise names the appliances that need a visit. (#7261)
