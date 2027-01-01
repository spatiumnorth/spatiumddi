### Fixed

- **Restoring a backup that holds no SSH keys no longer ends key sign-in
  on every appliance (#6714).** The key given to the installer is imported
  into the settings and is nowhere else from then on. A backup made before
  that, or on an install that never had a key, put its empty list in the
  place of this install's keys, and each appliance then switched key
  sign-in off without a word in the result. Now this install keeps its own
  keys when the backup holds none, also when the snapshot from before an
  upgrade is put back. A backup that holds keys still replaces them, so a
  key you removed since then comes back. The result of the restore names
  the keys that were kept, the ones that came with the backup and the ones
  that no longer sign in. A backup made before release 2026.06.11-1 has no
  place for keys: after such a one they still end, and the result says so
  and names them.
