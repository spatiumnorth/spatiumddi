### Fixed

- **The NetBox preview names the addresses that no subnet will hold
  (#7158).** A prefix with a smaller prefix inside it becomes a block, and
  a block holds no addresses. The hosts of an office `/24` with one `/32`
  in it were counted by the preview and then failed one by one at the
  commit. The preview now leaves them out of the plan, says how many there
  are for each prefix, and what to do to import them too. The same goes
  for addresses that are in no prefix at all. It still counts the
  addresses of a prefix that overlaps another subnet you have already. The
  commit refuses such a prefix and names that subnet.
