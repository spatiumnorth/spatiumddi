### Fixed

- **Signing in through a healthy node no longer hangs while another node
  goes away (#7661).** On a three-node appliance, a node's web server could
  look the API up in another node's DNS copy, and keep to that copy for as
  long as people used the console. It happened after the node had restarted.
  When the other node then left or lost its power, every request through the
  healthy node waited, for up to a minute. In Kubernetes, and so on the
  appliance, the web server now uses the cluster address of the API and looks
  nothing up in DNS. Docker Compose is unchanged, and so is an
  `apiUpstream.host` that names another namespace or a host outside the
  cluster.
