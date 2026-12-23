### Fixed

- Appliance: an image import cut off by a k3s restart no longer holds its copy
  on `/var` for 24 hours. Every k3s start now removes the temporary containerd
  leases an earlier run left behind, so a k3s crash loop during the first boot
  cannot fill the disk that way (#5948).
