### Fixed

- Certificate monitoring: a target with a mistyped Server name no longer stops the scheduled check of every other target; its row says what is wrong, and such a name is now refused when saved. Targets in "Do not probe" networks can no longer crowd out the others. A target given another host, port or server name drops the old certificate, its history and its alerts, and is checked again at once. A target made without a display name goes by its host after the host is corrected. An emptied Port box is refused instead of being saved as 443. (#6996, #7022, #7023, #6761, #6762)
