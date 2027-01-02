### Fixed

- Demoting control-plane nodes no longer waits up to half a minute before the leaving nodes start to leave, when the Redis master was running on one of them. ([#5749](https://github.com/spatiumnorth/spatiumddi/issues/5749))
