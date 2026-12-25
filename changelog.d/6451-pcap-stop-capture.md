### Fixed

- **Stop capture now stops a capture on the control plane (#6451).** It only changed what the page showed: tcpdump ran on to the capture's own limit, the capture then read "completed" and all of it was kept. It now ends within a few seconds, stays "cancelled", and what was captured up to then can be downloaded, also when the worker was restarted during the capture. A queued capture can be stopped from the page too, and pressing Stop as a capture finishes no longer deletes it (the page sends `DELETE …?stop=true`). A capture whose worker died is no longer started a second time.
