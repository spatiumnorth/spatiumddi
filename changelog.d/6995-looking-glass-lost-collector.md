### Fixed

- **A Looking Glass session is no longer called established when its
  collector is gone (#6995).** Only the collector sees a session, and the
  state it sent last stayed on every page: the Dashboard counted the
  session as established, the Sessions tab drew an uptime that went on,
  and the rule *BGP Looking Glass session down* found nothing. Such a
  session is now *unknown*, with the reason and the last reported state
  beside it, in the API and for the Copilot too, and the Dashboard counts
  it by itself. A collector that stops reporting raises one alert of that
  rule, which names the sessions that were established and ends when it
  reports again. The Routes tab says whose routes are the last ones
  reported. The sessions of a disabled collector are unknown as well, and
  raise no alert. A peer that is moved to another collector no longer
  keeps the state that the first one had sent.
