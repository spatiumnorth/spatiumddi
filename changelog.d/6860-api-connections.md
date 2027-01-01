### Fixed

- **Pods no longer wait on the API server of a replaced member (#6860).**
  A box that is replaced and not switched off keeps its Kubernetes API
  server, without the cluster's data. A pod on another member that was
  connected to it stayed connected and heard of no change any more. New
  volumes were not made, for instance, and what waited for one did not
  start, until that pod was restarted. Each member now ends such
  connections within about a minute of the box leaving, and the pods
  connect to a member again. A member that is only slow or restarts keeps
  its connections. This comes with the upgrade of the members that stay.
  The release on the replaced box does not matter.
