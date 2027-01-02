### Fixed

- The serial of a BIND9 zone no longer goes back when DNSSEC is turned off for it, or when the zone moves to other views (the first view added to the group, the last one removed, a view renamed, or a view that starts answering from another view's identical copy). A secondary that already held the higher serial of a signed zone saw nothing new and kept the old data until the serial caught up (#6215).
