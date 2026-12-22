### Fixed

- **A new api pod answers at once when it turns Ready (#5763).**
  FastAPI builds an included router's routes the first time a request's
  route match walks past them, on the event loop. With about 1,300
  routes, a new api pod's first request to a late route held the pod
  silent for 3 to 6 s, not even answering `/health/live`, just after it
  turned Ready. On a multi-node appliance every api pod restart was
  followed by seconds of 503 "starting" pages and unanswered API calls.
  The api now builds every route's state at startup, before it listens,
  so a new pod turns Ready about 3 s later and answers at once.
