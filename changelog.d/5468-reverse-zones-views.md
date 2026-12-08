### Fixed

- Auto-created reverse zones now follow the views correctly in three cases #5316 left out: Edit Zone moving a forward zone to another view carries the reverse zones of a subnet wider than one reverse zone (a /23, a /22) with it; a subnet whose forward zone is served in every view gets its own reverse zone when the group's wider reverse zone is pinned to one view only, instead of leaving the other views with no PTR; and an address put in an additional zone of another view than its subnet's gets a reverse zone, and its PTR, in that view (#5468, #5469, #5470).
