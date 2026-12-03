### Fixed

- A multi-select custom field now shows a stored item whose option was later removed as a ticked choice marked "no longer an option" in Edit Subnet, Edit IP Block and Edit Address, and the API keeps such an item when the field is changed, so ticking another option no longer fails; unticking the item removes it, and it cannot be added back (#5083).
