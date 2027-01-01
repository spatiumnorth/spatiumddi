### Fixed

- **Appliance, Cluster: the "Cluster load" chart reads right** (#6812, #6845). The percentages of its scale are no longer cut off, and the curve grows from the right edge instead of stretching a few seconds over the three minutes of the heading.
- **Numbers and marks no longer lag or double up** (#6847, #6947, #7214). The Dashboard's "Circuit alerts" tile shows its two counts apart instead of adding them, the dot at Packet capture's Live tab goes when the capture has ended or was deleted, and a DHCP server's page drops "pending approval" as soon as you approve.
- **IPAM messages stay with what they are about** (#6876, #6945, #6975). A refused edit or Restore is no longer shown in the next subnet, Edit address and Allocate IP no longer ask you to save again after saving, and Move block no longer shows one target's refusal under another.
- **A taken reverse name (PTR) is named** (#6850) in the conflict box, which used to draw it as an empty MAC conflict.
- **Dark theme: the calendar icon of date boxes can be seen** (#6932). The browser now draws its own controls for a dark page.
