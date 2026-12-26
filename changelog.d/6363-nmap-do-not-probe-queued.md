### Fixed

- **A subnet marked Do not probe while its Nmap scan waited its turn is no longer scanned** ([#6363](https://github.com/spatiumnorth/spatiumddi/issues/6363)). The scan now looks again when it starts and fails with the reason, and a mark set while it runs ends it within seconds. A scan a superadmin started over an existing mark still runs. A scan cancelled and deleted while it waited no longer leaves an error in the worker log.
