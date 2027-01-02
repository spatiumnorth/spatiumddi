### Fixed

- **An open alert now shows the latest time, not a few bare digits (#6124).**
  After a second sweep, "IP free but responding" and "Unknown MAC in static
  range" alerts kept the first time and ended in "[now: 58.986019]". Their
  message, and that of every other alert that names a time, an age, a running
  count or an address (route flaps, stale reservations, backups, quiet
  appliances and more), is now rewritten in full with the latest reading,
  without notifying again. Alerts that judge a level against a threshold
  still keep the message they fired with and add "[now: ...]". A backup alert
  also no longer gains an empty "[now: ]" while the next run is in progress.
