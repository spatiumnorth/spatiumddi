### Fixed

- **A Redis copy with an empty volume no longer becomes the master of
  copies that have data (#6861).** When the copy that is the master came
  back on a new volume before the others had chosen another one, it
  started as an empty master. The others could copy that then, and the
  background jobs that were waiting in Redis were gone from every copy.
  That could happen when a copy's volume was deleted by hand, as the
  chart's README describes for a copy that has no node to run on. The new
  copy now waits until one with data is the master, asks for that itself
  when it does not happen within ten seconds, and then fetches the data
  from there. While it waits, its log says what for.
