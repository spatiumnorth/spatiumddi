### Fixed

- **A Redis that accepts connections and does not answer no longer stops sign-ins or the API** (#7547, #7591). A Redis that was paused or swapping was waited for without a limit: nobody could sign in, and after about 30 changes to DNS data the API stopped answering altogether. Every request that asks Redis now gives up after a few seconds and goes on as it does when Redis is down. A sign-in takes about five seconds longer than usual during such a time.
