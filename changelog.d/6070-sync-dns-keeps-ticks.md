### Fixed

- Sync DNS (subnet, block and space) no longer ticks rows again that you unticked when its list is read again (returning to the tab, a reconnect or Re-check), which could make Apply overwrite a record you meant to keep. Your ticks stay, new rows arrive unticked, rows that are new, changed or gone are named, and Apply waits until you say you have checked them ([#6070](https://github.com/spatiumnorth/spatiumddi/issues/6070)).
