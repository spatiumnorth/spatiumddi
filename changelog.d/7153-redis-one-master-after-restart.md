### Fixed

- **A Redis master that restarts no longer starts beside a new one
  (Redis with Sentinel, #7153).** Its pod asks the others who is the
  master. When it came back just while they chose another one, it still
  started as the master now and then, for ten seconds and more, and what
  was written to it was gone. That happened when a Sentinel went over to
  the new master between two of its questions, or when only one of them
  answered. Now an answer counts only when all of it comes from one
  moment. And when just one Sentinel answers, the pod asks it whether
  they can choose another master, and waits for that one if they can.
