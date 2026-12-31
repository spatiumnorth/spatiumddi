### Fixed

- A change that would leave no superadmin able to sign in is now refused: turning off or deleting the provider they sign in through, removing or repointing the group mapping that gives them the right, deleting the group that mapping points to, or removing the last local superadmin when no provider can give it (#7375). A connection or secret change on the only such provider asks first.
