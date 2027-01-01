### Fixed

- **A Fleet row made after `spatium-pair` has its "appliance" chip** (#6790). The tool leaves the appliance's role file readable by root only, to protect the pairing code in it, and the supervisor then could not tell the control plane what the appliance is. A row that is missing the chip gets it on a heartbeat once the appliance runs this release.
