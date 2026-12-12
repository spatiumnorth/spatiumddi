### Fixed

- **IPAM tree "Clear the filter" keeps keyboard focus (#5380).**
  Pressing it under "Nothing in the tree matches" emptied the filter
  and removed the button, leaving focus on the page body. Focus now
  moves to the filter box, as the box's own clear button does.
