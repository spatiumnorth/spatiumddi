### Fixed

- A slot switch at the node's console (F7, then b) now says when the other slot's release cannot run on the migrated database and names the pre-upgrade snapshot; on Yes it becomes the default at once, as a rollback in the web UI does. A release from 1.1.2 on that is booted on trial onto such a database no longer commits itself, and Fleet's "control plane not converged" note says why (#6321).
