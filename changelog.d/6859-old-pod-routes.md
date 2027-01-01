### Fixed

- **A replaced member that is promoted again finds its pod network free
  (#6859).** Replace does not touch the box itself. A box that goes on
  running keeps its routes to the pods of the other nodes, and those to
  a node that is replaced after it are never removed. When the box was
  promoted again and given the pod subnet that such a route names, no
  pod on it got an answer, its row stayed `joining`, and only a reboot
  helped. The box now takes these routes away when it joins again, as a
  demoted member already did. Routes that name a protocol, such as a
  static route of your own, stay. A box gets this with the upgrade to
  this release. One on an older release needs a reboot before it is
  promoted again.
