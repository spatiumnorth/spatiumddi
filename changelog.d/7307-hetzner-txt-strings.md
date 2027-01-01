### Fixed

- **A TXT record of several strings at Hetzner, such as a DKIM key in two parts,
  is published once** ([#7307](https://github.com/spatiumnorth/spatiumddi/issues/7307)).
  Sync with Servers no longer adds a second copy joined into one string, and
  Drift no longer lists the saved record as missing. A `\DDD` code keeps its
  meaning. Upgrade note: if an earlier version already added the joined copy,
  the name has two records with the same text. Sync with Servers names them in
  a note; delete the joined one.
