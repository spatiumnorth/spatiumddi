### Fixed

- A demoted member's leave retries its first read of its own etcd member list for up to 30 s before it refuses, so one slow answer from k3s (a 2 s MemberList deadline missed under a loaded seed) no longer leaves the node an etcd voter until it is demoted again. It still refuses, with the same message, and wipes nothing, when the list stays unreadable (#5613).
