### Fixed

- **A node with more than 50 images no longer keeps an old supervisor after an upgrade (#6745).**
  A node told the cluster only its 50 biggest images, and the supervisors go by
  that list when they put right a node that was off, or lost power, during an
  upgrade (#6607). With the supervisor's image not on it, the node stayed on
  its old supervisor or had none. A node now lists every image it has.
