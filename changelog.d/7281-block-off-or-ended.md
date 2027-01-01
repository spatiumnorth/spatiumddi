### Fixed

- Block on the New devices page, and the Copilot's `block_mac`, now block a device whose earlier MAC block is switched off or has ended: that block is switched on again with no end and the new reason, instead of nothing happening while the dialog closed as after a success. A new block also reaches Windows and FortiGate DHCP servers at once. Block MAC on the MAC Blocks tab says when the block it found is not in force (#7281).
