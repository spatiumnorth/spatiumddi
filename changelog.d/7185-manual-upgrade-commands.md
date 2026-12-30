### Fixed

- **The "Manual upgrade" commands no longer leave an install half on the old release** (#7185, #7189). On Docker Compose the dialog now has you set `SPATIUMDDI_VERSION` in `.env`, so a later `docker compose up -d` does not put the old release back. The Helm command clears `image.tag`, so later chart upgrades bring the new images. For a release older than the running one, no command is offered: database changes only go forward.
