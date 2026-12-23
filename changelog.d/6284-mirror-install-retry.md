### Fixed

- **A mirrored install that stopped before its file systems were made can be run again.** The next attempt took the half-made RAID arrays for somebody else's and refused both disks. The installer now recognises the arrays it created itself on a disk whose install never finished. Reinstalling over an existing mirror also no longer stops with "Device or resource busy", and a disk that carries another RAID array next to a SpatiumDDI one is now refused. The refusal names the array and the commands that remove it ([#6284](https://github.com/spatiumnorth/spatiumddi/issues/6284)).
