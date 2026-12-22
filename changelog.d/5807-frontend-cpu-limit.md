### Fixed

- **A node's web UI and `/api/` no longer stall for seconds under a
  steady stream of new connections (#5807).** The frontend's nginx
  carried a 200m CPU limit, a CFS quota of 20 ms of CPU in each
  100 ms period shared by all of its workers. A burst of TLS
  handshakes used it up period after period, and on a three-node
  appliance under 10 new HTTPS connections a second per node every
  request through a node's web port was held 1 to 2.5 s about once
  a minute. The frontend now has no CPU limit; its 50m request still
  sets its share when the node is busy, and its memory limit stays.
  The chart render gate refuses a frontend CPU limit.
