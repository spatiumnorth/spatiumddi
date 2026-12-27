### Fixed

- **A control-plane node that was off during an upgrade can be upgraded
  from Fleet again (#6607).** All supervisors run one image. When the other
  nodes had been upgraded, a node that was switched off came back on its old
  release, which does not have the new image. Its supervisor never started,
  the node sent no heartbeat, and **Schedule OS upgrade** was accepted
  without anything happening. The same happened to a member when the seed
  was upgraded first. The supervisors of the upgraded nodes now set such a
  node's supervisor back to the image that the node has, after a minute, and
  it gets the new one with its upgrade. This also brings back a node that an
  earlier upgrade has left behind.
