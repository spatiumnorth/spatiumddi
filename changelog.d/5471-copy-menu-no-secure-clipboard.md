### Fixed

- Copy IP / Copy FQDN / Copy MAC (and the DNS record and zone menu Copy items) now copy on a console served over plain HTTP: the clipboard fallback mounts inside the open menu so focus stays on it, reports failure when it can't take focus, and the menu items tell the operator when a copy failed (#5471).
