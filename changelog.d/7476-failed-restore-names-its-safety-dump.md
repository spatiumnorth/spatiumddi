### Fixed

- A failed restore that may have changed something now says where its pre-restore safety dump is, in the answer and in the audit log, and the Backup page no longer shows an earlier restore's safety dump under the error. Whether the restore's transaction was committed is now asked of the database, and after a failed selective restore the database's counters are set past their rows. (#7476)
