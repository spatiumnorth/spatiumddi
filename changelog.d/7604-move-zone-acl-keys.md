### Fixed

- Move zone warns, and asks for the lost-grant acknowledgement, when an ACL in the zone's lists lets a TSIG key in and the target group's ACL of the same name does not. It said nothing, and transfers with that key were refused after the move (#7604).
