### Fixed

- The alert for a failed rolling upgrade no longer says to abort a run that has already ended, or to read a log file that does not exist, or to use `helm`, which the appliance does not have. The Rolling Upgrade page now shows the last run's "Next step" when it failed, until a new run is planned (#7399).
