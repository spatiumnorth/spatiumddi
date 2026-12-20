### Fixed

- The "update available" notice is now worked out when it is read, against the version actually running, instead of trusting the answer the release check stored. After a slot upgrade or rollback the check could run in the previous version's worker and leave a wrong notice, such as offering an older release, for up to a day.
