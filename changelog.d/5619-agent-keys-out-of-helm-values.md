### Fixed

- Appliance: the DNS and DHCP agent keys are no longer copied into the k3s HelmChart resources (`spatiumddi-appliance`, `spatium-bootstrap`, `spatium-control`). They are kept in Secrets that the charts read through `spec.valuesSecrets`; the bootstrap release no longer carries them while its role pods are off, and an existing appliance drops them from the HelmChart on its next role apply or first-boot render. Builds on #5619.
