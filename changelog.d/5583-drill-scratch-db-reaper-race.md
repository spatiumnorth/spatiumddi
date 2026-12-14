### Fixed

- A restore drill's scratch database could be dropped by the orphan reaper on another worker in the moment between its creation and the drill connecting to it, failing the drill; scratch databases now carry their creation time and are left alone for five minutes.
