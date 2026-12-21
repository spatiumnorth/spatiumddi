### Fixed

- **Appliance k3s v1.36.5+k3s1 → v1.36.7+k3s1 (#5750).** A patch on the same Kubernetes minor, so a slot revert to 1.1.0 stays possible. It brings the two upstream patch releases since v1.36.5: Kubernetes 1.36.6 and 1.36.7, containerd 2.3.7, flannel 0.28.11, runc 1.5.3, and helm-controller 0.17.11 with klipper-helm 0.14.0. The Kubernetes minor (v1.37) is tracked separately for 1.2.0 (#5751).
