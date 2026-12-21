### Fixed

- A DNS agent poll no longer ships more than `DNS_AGENT_MAX_IN_FLIGHT` unacknowledged ops per server: a page that cut a change no longer adds the change's tail past the cap, but holds the whole change back until acks free room (a single change larger than the room waits for the in-flight ops to be acknowledged, then ships whole) ([#5608](https://github.com/spatiumnorth/spatiumddi/issues/5608)).
