### Fixed

- **Block Sync blocks a Meraki client in every network that knows it (#6992).**
  A device policy holds in one network. A client that two networks of the
  organization had seen was blocked in the first one only, and the page said
  "pushed". Now it is blocked in every appliance network that has seen it in the
  last 31 days, and in one where it turns up later within the hour. When a
  network refuses the block, or cannot be asked, the target says which one. Blocks
  from before this upgrade are put into the other networks within an hour.
- When a Meraki network does not find a client any more, its block stays on the
  page with an error after the lift (#6992), because the policy can still be set
  there. Set it to Normal in the Meraki dashboard. SpatiumDDI does not see that,
  so the error goes only when the network finds the client again or is deleted.
