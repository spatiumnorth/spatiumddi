### Fixed

- **A Redis master that restarts no longer starts beside a new one
  (Redis with Sentinel, #7153).** Its pod asks the others who is the
  master. When it came back just while they chose another one, it still
  started as the master now and then, for ten seconds and more, and what
  was written to it was gone. That happened when a Sentinel went over to
  the new master between two of its questions, when only one of them
  answered, or when one of them had stood still for some seconds, so that
  they chose later than usual. Now an answer counts only when all of it
  comes from one moment. When just one Sentinel answers, the pod asks it
  whether they can choose another master, and waits for that one if they
  can. And when one of them stood still, the pod waits as well, if they
  can choose again before they would find it. A Sentinel also stands
  still less often: its container has no CPU limit any more, which held it
  for one to two seconds now and then.
