### Fixed

- BIND9: a server group with recursion turned off now renders `recursion no;` in every view, including the views synthesized for geo steering and the match-any catch-all. Previously only the options block was switched off, and a view that kept its own recursion flag on answered recursive queries for any client allowed to query it. The agent applies the same rule to a bundle from an older control plane. Groups with recursion on render as before.
